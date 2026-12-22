import {
  CanActivate,
  ExecutionContext,
  INestApplication,
  UnauthorizedException,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { CACHE_MANAGER } from '@nestjs/cache-manager';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import request from 'supertest';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { SessionManagerService } from './session/session-manager.service';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { RolesGuard } from '../authorization/guards/roles.guard';
import { RejectDuplicateJsonKeysGuard } from '../common/guards/reject-duplicate-json-keys.guard';

// The logout/refresh routes never touch AuthService; only its class is needed
// as an injection token. Stubbing the module keeps this spec independent of
// AuthService's own (heavy) import graph.
jest.mock('./auth.service', () => ({ AuthService: class AuthService {} }));
// Pulled in by DTOs of other routes; its jsdom dependency ships ESM that
// Jest's CommonJS runtime cannot load. Not used by logout/refresh.
jest.mock('isomorphic-dompurify', () => ({
  __esModule: true,
  default: { sanitize: (s: string) => s },
}));
// @Audit() only attaches metadata; the real module drags in AuditService.
jest.mock('../audit-log/interceptors/audit-logging.interceptor', () => ({
  Audit: () => () => undefined,
}));

/**
 * #1720: POST /auth/logout must require a valid access token, revoke the
 * refresh token of the current session, and make a later POST /auth/refresh
 * with that token fail with 401.
 */
describe('POST /auth/logout — refresh token revocation (#1720)', () => {
  let app: INestApplication;
  let sessions: SessionManagerService;
  const store = new Map<string, any>();

  const cacheMock = {
    get: jest.fn((key: string) => Promise.resolve(store.get(key) ?? null)),
    set: jest.fn((key: string, val: any) => {
      store.set(key, val);
      return Promise.resolve();
    }),
    del: jest.fn((key: string) => {
      store.delete(key);
      return Promise.resolve();
    }),
  };

  // Stand-in for the passport JWT strategy: the access token is "access:<sid>".
  // Like JwtStrategy.validate, it rejects tokens whose session was revoked.
  const fakeJwtGuard: CanActivate = {
    async canActivate(ctx: ExecutionContext) {
      const req = ctx.switchToHttp().getRequest();
      const match = /^Bearer access:(.+)$/.exec(req.headers.authorization ?? '');
      if (!match) throw new UnauthorizedException();
      const session = await sessions.getSession(match[1]);
      if (!session) throw new UnauthorizedException('Session has been revoked');
      req.user = { id: session.userId, userId: session.userId, sessionId: match[1] };
      return true;
    },
  };

  let nextSid = '';
  const jwtServiceMock = {
    // issueTokens signs { sub, userId, email, sid }; expose the sid as the token.
    sign: jest.fn((payload: { sid: string }) => {
      nextSid = payload.sid;
      return `access:${payload.sid}`;
    }),
  };

  const configServiceMock = {
    get: jest.fn((_key: string, def?: any) => def ?? undefined),
  };

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [
        SessionManagerService,
        { provide: AuthService, useValue: {} },
        { provide: CACHE_MANAGER, useValue: cacheMock },
        { provide: JwtService, useValue: jwtServiceMock },
        { provide: ConfigService, useValue: configServiceMock },
      ],
    })
      .overrideGuard(JwtAuthGuard)
      .useValue(fakeJwtGuard)
      .overrideGuard(RolesGuard)
      .useValue({ canActivate: () => true })
      .overrideGuard(RejectDuplicateJsonKeysGuard)
      .useValue({ canActivate: () => true })
      .compile();

    app = moduleRef.createNestApplication();
    await app.init();
    sessions = moduleRef.get(SessionManagerService);
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(() => {
    store.clear();
    jest.clearAllMocks();
  });

  async function login(userId = 'user-1') {
    const pair = await sessions.issueTokens(userId, 'GKEY');
    return { ...pair, sid: nextSid };
  }

  it('rejects logout without an access token (401)', async () => {
    await request(app.getHttpServer()).post('/auth/logout').send({}).expect(401);
  });

  it('rejects logout with an invalid access token (401)', async () => {
    await request(app.getHttpServer())
      .post('/auth/logout')
      .set('Authorization', 'Bearer not-a-token')
      .send({})
      .expect(401);
  });

  it('revokes the session refresh token: a later /auth/refresh returns 401', async () => {
    const { accessToken, refreshToken } = await login();

    await request(app.getHttpServer())
      .post('/auth/logout')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({})
      .expect(200, { message: 'Logged out successfully' });

    await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken })
      .expect(401);
  });

  it('revokes the refresh token passed in the body', async () => {
    const { accessToken, refreshToken } = await login();

    await request(app.getHttpServer())
      .post('/auth/logout')
      .set('Authorization', `Bearer ${accessToken}`)
      .send({ refreshToken })
      .expect(200);

    await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken })
      .expect(401);
  });

  it('makes the access token of the logged-out session unusable for a second logout', async () => {
    const { accessToken } = await login();
    const server = app.getHttpServer();

    await request(server).post('/auth/logout').set('Authorization', `Bearer ${accessToken}`).expect(200);
    await request(server).post('/auth/logout').set('Authorization', `Bearer ${accessToken}`).expect(401);
  });

  it('only ends the current session: another device keeps refreshing', async () => {
    const phone = await login();
    const laptop = await login();

    await request(app.getHttpServer())
      .post('/auth/logout')
      .set('Authorization', `Bearer ${phone.accessToken}`)
      .expect(200);

    const res = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: laptop.refreshToken })
      .expect(200);
    expect(res.body.refreshToken).toBeTruthy();
    expect(res.body.refreshToken).not.toBe(laptop.refreshToken);
  });

  it('does not revoke a refresh token that belongs to another user', async () => {
    const mallory = await login('user-mallory');
    const alice = await login('user-alice');

    await request(app.getHttpServer())
      .post('/auth/logout')
      .set('Authorization', `Bearer ${mallory.accessToken}`)
      .send({ refreshToken: alice.refreshToken })
      .expect(200);

    await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken: alice.refreshToken })
      .expect(200);
  });

  it('/auth/refresh still rotates a live token (and rejects missing tokens with 400)', async () => {
    const { refreshToken } = await login();
    const res = await request(app.getHttpServer())
      .post('/auth/refresh')
      .send({ refreshToken })
      .expect(200);
    expect(res.body.accessToken).toBeTruthy();

    await request(app.getHttpServer()).post('/auth/refresh').send({}).expect(400);
  });
});

describe('SessionManagerService.revokeRefreshToken (#1720)', () => {
  const store = new Map<string, any>();
  const cache = {
    get: jest.fn((k: string) => Promise.resolve(store.get(k) ?? null)),
    set: jest.fn((k: string, v: any) => (store.set(k, v), Promise.resolve())),
    del: jest.fn((k: string) => (store.delete(k), Promise.resolve())),
  };
  let service: SessionManagerService;

  beforeEach(async () => {
    store.clear();
    const moduleRef = await Test.createTestingModule({
      providers: [
        SessionManagerService,
        { provide: CACHE_MANAGER, useValue: cache },
        { provide: JwtService, useValue: { sign: () => 'tok' } },
        { provide: ConfigService, useValue: { get: (_k: string, d?: any) => d } },
      ],
    }).compile();
    service = moduleRef.get(SessionManagerService);
  });

  it('returns false for unknown or empty tokens', async () => {
    await expect(service.revokeRefreshToken('')).resolves.toBe(false);
    await expect(service.revokeRefreshToken('nope')).resolves.toBe(false);
  });

  it('revokes a live token and its session', async () => {
    const { refreshToken } = await service.issueTokens('u1', 'GKEY');
    await expect(service.revokeRefreshToken(refreshToken, 'u1')).resolves.toBe(true);
    await expect(service.getUserSessions('u1')).resolves.toEqual([]);
    await expect(service.refreshTokens(refreshToken)).rejects.toBeInstanceOf(UnauthorizedException);
  });

  it('leaves a token owned by another user alone', async () => {
    const { refreshToken } = await service.issueTokens('u1', 'GKEY');
    await expect(service.revokeRefreshToken(refreshToken, 'u2')).resolves.toBe(false);
    await expect(service.refreshTokens(refreshToken)).resolves.toHaveProperty('refreshToken');
  });
});
