const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const EventEmitter = require('eventemitter3');

const AUTH_MODES = {
  MUTUAL_TLS: 'mtls',
  CERTIFICATE: 'certificate',
  JWT_TOKEN: 'jwt',
  API_KEY: 'api_key',
  CHALLENGE_RESPONSE: 'challenge_response'
};

const DEVICE_TYPES = {
  PLC: 'plc',
  SENSOR: 'sensor',
  ACTUATOR: 'actuator',
  HMI: 'hmi',
  ROBOT: 'robot',
  GATEWAY: 'gateway',
  INDUSTRIAL_SENSOR: 'industrial_sensor'
};

const SECURITY_LEVELS = {
  LEVEL_0: 0,
  LEVEL_1: 1,
  LEVEL_2: 2,
  LEVEL_3: 3,
  LEVEL_4: 4
};

class DeviceAuthenticator extends EventEmitter {
  constructor(options = {}) {
    super();
    
    this.authId = options.authId || `auth-${uuidv4().slice(0, 8)}`;
    this.jwtSecret = options.jwtSecret || crypto.randomBytes(64).toString('hex');
    this.jwtExpiresIn = options.jwtExpiresIn || '1h';
    this.tokenRefreshThreshold = options.tokenRefreshThreshold || 300000;
    this.maxAuthenticationAttempts = options.maxAuthenticationAttempts || 5;
    this.lockoutDuration = options.lockoutDuration || 300000;
    this.challengeTimeout = options.challengeTimeout || 10000;
    
    this.authorizedDevices = new Map();
    this.activeTokens = new Map();
    this.pendingChallenges = new Map();
    this.failedAttempts = new Map();
    this.lockedDevices = new Map();
    
    this.certificateAuthority = this.initializeCA();
    this.logger = options.logger || console;
    
    this.stats = {
      totalAuthentications: 0,
      successfulAuthentications: 0,
      failedAuthentications: 0,
      revokedTokens: 0,
      activeSessions: 0,
      lockedAccounts: 0
    };
    
    this.startCleanupTimer();
  }

  initializeCA() {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    
    return {
      privateKey,
      publicKey,
      certificates: new Map(),
      crl: new Set()
    };
  }

  registerDevice(deviceInfo) {
    const deviceId = deviceInfo.deviceId || uuidv4();
    const now = Date.now();
    
    const apiKeyValue = deviceInfo.apiKey || (deviceInfo.credentials && deviceInfo.credentials.apiKey);
    
    const device = {
      deviceId,
      deviceType: deviceInfo.deviceType || DEVICE_TYPES.SENSOR,
      deviceName: deviceInfo.deviceName || `device-${deviceId}`,
      securityLevel: deviceInfo.securityLevel ?? SECURITY_LEVELS.LEVEL_2,
      authMode: deviceInfo.authMode || AUTH_MODES.JWT_TOKEN,
      allowedIPs: deviceInfo.allowedIPs || null,
      allowedNetworks: deviceInfo.allowedNetworks || null,
      apiKey: apiKeyValue ? this.hashApiKey(apiKeyValue) : null,
      publicKey: deviceInfo.publicKey || null,
      certificate: deviceInfo.certificate || null,
      certificateSerial: null,
      attributes: deviceInfo.attributes || {},
      permissions: deviceInfo.permissions || ['read', 'write'],
      createdAt: now,
      lastAuthenticated: null,
      lastSeen: now,
      status: 'active'
    };

    if (device.authMode === AUTH_MODES.CERTIFICATE || device.authMode === AUTH_MODES.MUTUAL_TLS) {
      device.certificateSerial = this.issueCertificate(device);
    }

    this.authorizedDevices.set(deviceId, device);
    
    this.logger.info(`Device registered: ${deviceId} (${device.deviceType})`);
    this.emit('device:registered', { deviceId, device });
    
    return {
      success: true,
      deviceId,
      authMode: device.authMode,
      certificateFingerprint: device.certificateSerial ? crypto.createHash('sha256').update(device.certificateSerial).digest('hex') : null,
      device,
      credentials: this.generateCredentials(device)
    };
  }

  generateCredentials(device) {
    const credentials = {};
    
    if (device.authMode === AUTH_MODES.JWT_TOKEN) {
      credentials.token = this.generateJWT(device);
    }
    
    if (device.authMode === AUTH_MODES.API_KEY) {
      const apiKey = crypto.randomBytes(32).toString('hex');
      credentials.apiKey = apiKey;
      device.apiKey = this.hashApiKey(apiKey);
    }
    
    if (device.authMode === AUTH_MODES.MUTUAL_TLS || device.authMode === AUTH_MODES.CERTIFICATE) {
      credentials.certificate = device.certificate;
      credentials.caCertificate = this.certificateAuthority.publicKey;
    }
    
    return credentials;
  }

  hashApiKey(apiKey) {
    return crypto.createHash('sha256').update(apiKey).digest('hex');
  }

  issueCertificate(device) {
    const serial = crypto.randomBytes(16).toString('hex');
    const subject = `CN=${device.deviceName}, O=IIoT, OU=MEC, L=SH, C=CN`;
    
    const cert = {
      serial,
      subject,
      deviceId: device.deviceId,
      publicKey: device.publicKey || this.generateDevicePublicKey(),
      validFrom: Date.now(),
      validTo: Date.now() + 365 * 24 * 60 * 60 * 1000,
      signature: null,
      revoked: false
    };
    
    const certData = JSON.stringify({
      serial: cert.serial,
      subject: cert.subject,
      deviceId: cert.deviceId,
      publicKey: cert.publicKey,
      validFrom: cert.validFrom,
      validTo: cert.validTo
    });
    
    cert.signature = crypto.sign('sha256', Buffer.from(certData), this.certificateAuthority.privateKey)
      .toString('hex');
    
    this.certificateAuthority.certificates.set(serial, cert);
    
    if (!device.certificate) {
      device.certificate = cert;
    } else if (typeof device.certificate === 'string') {
      device.certificate = {
        pem: device.certificate,
        ...cert
      };
    } else {
      device.certificate = {
        ...device.certificate,
        ...cert
      };
    }
    
    return serial;
  }

  generateDevicePublicKey() {
    const { publicKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' }
    });
    return publicKey;
  }

  authenticate(authRequest) {
    this.stats.totalAuthentications++;
    
    const { deviceId } = authRequest;
    const mode = authRequest.mode || authRequest.authMode;
    const now = Date.now();
    
    if (this.isLockedOut(deviceId)) {
      this.stats.failedAuthentications++;
      this.emit('auth:failed', { deviceId, reason: 'account_locked' });
      return { success: false, reason: 'account_locked', error: 'Device is locked out', retryAfter: this.getLockoutRemaining(deviceId) };
    }
    
    const device = this.authorizedDevices.get(deviceId);
    if (!device) {
      this.recordFailedAttempt(deviceId);
      this.stats.failedAuthentications++;
      this.emit('auth:failed', { deviceId, reason: 'unknown_device' });
      return { success: false, reason: 'unknown_device', error: 'Unknown device' };
    }
    
    if (device.status !== 'active') {
      this.stats.failedAuthentications++;
      this.emit('auth:failed', { deviceId, reason: 'device_inactive' });
      return { success: false, reason: 'device_inactive', error: 'Device is not active' };
    }
    
    if (authRequest.sourceIp && device.allowedIPs && !device.allowedIPs.includes(authRequest.sourceIp)) {
      this.recordFailedAttempt(deviceId);
      this.stats.failedAuthentications++;
      this.emit('auth:failed', { deviceId, reason: 'ip_not_allowed' });
      return { success: false, reason: 'ip_not_allowed', error: 'IP address not allowed' };
    }
    
    let authResult;
    switch (mode || device.authMode) {
      case AUTH_MODES.MUTUAL_TLS:
        authResult = this.authenticateMTLS(authRequest, device);
        break;
      case AUTH_MODES.CERTIFICATE:
        authResult = this.authenticateCertificate(authRequest, device);
        break;
      case AUTH_MODES.JWT_TOKEN:
        authResult = this.authenticateJWT(authRequest, device);
        break;
      case AUTH_MODES.API_KEY:
        authResult = this.authenticateAPIKey(authRequest, device);
        break;
      case AUTH_MODES.CHALLENGE_RESPONSE:
        authResult = this.authenticateChallengeResponse(authRequest, device);
        break;
      default:
        authResult = { success: false, reason: 'unsupported_mode', error: 'Unsupported authentication mode' };
    }
    
    if (authResult.success) {
      this.stats.successfulAuthentications++;
      device.lastAuthenticated = now;
      device.lastSeen = now;
      this.clearFailedAttempts(deviceId);
      
      const session = this.createSession(device, authRequest);
      
      this.emit('auth:success', { deviceId, device, session });
      return {
        success: true,
        device,
        session,
        token: session.token,
        permissions: device.permissions
      };
    } else {
      this.recordFailedAttempt(deviceId);
      this.stats.failedAuthentications++;
      const reason = authResult.reason || authResult.error || 'invalid_credentials';
      this.emit('auth:failed', { deviceId, reason });
      return { ...authResult, reason };
    }
  }

  authenticateMTLS(authRequest, device) {
    const clientCertificate = authRequest.clientCertificate || authRequest.certificate || (authRequest.credentials && authRequest.credentials.certificate);
    if (!clientCertificate) {
      return { success: false, error: 'Client certificate required' };
    }
    
    return this.verifyCertificate(clientCertificate, device);
  }

  authenticateCertificate(authRequest, device) {
    const certificate = authRequest.certificate || (authRequest.credentials && authRequest.credentials.certificate);
    if (!certificate) {
      return { success: false, error: 'Certificate required' };
    }
    
    return this.verifyCertificate(certificate, device);
  }

  verifyCertificate(certData, device) {
    const certString = typeof certData === 'string' ? certData : JSON.stringify(certData);
    
    if (typeof device.certificate === 'string') {
      if (certString === device.certificate) {
        return { success: true };
      }
    } else if (device.certificate && typeof device.certificate === 'object') {
      if (device.certificate.pem && certString === device.certificate.pem) {
        return { success: true };
      }
      const deviceCertString = JSON.stringify(device.certificate);
      if (certString === deviceCertString) {
        return { success: true };
      }
    }
    
    let cert;
    if (typeof certData === 'string') {
      try {
        cert = JSON.parse(certData);
      } catch (e) {
        return { success: false, error: 'Invalid certificate format' };
      }
    } else {
      cert = certData;
    }
    
    if (cert.revoked || this.certificateAuthority.crl.has(cert.serial)) {
      return { success: false, error: 'Certificate revoked' };
    }
    
    if (cert.validTo < Date.now()) {
      return { success: false, error: 'Certificate expired' };
    }
    
    if (cert.deviceId !== device.deviceId) {
      return { success: false, error: 'Certificate device mismatch' };
    }
    
    const certDataToVerify = JSON.stringify({
      serial: cert.serial,
      subject: cert.subject,
      deviceId: cert.deviceId,
      publicKey: cert.publicKey,
      validFrom: cert.validFrom,
      validTo: cert.validTo
    });
    
    const isValid = crypto.verify(
      'sha256',
      Buffer.from(certDataToVerify),
      this.certificateAuthority.publicKey,
      Buffer.from(cert.signature, 'hex')
    );
    
    if (!isValid) {
      return { success: false, error: 'Invalid certificate signature' };
    }
    
    return { success: true };
  }

  authenticateJWT(authRequest, device) {
    let token = authRequest.token || (authRequest.credentials && authRequest.credentials.token);
    const apiKey = authRequest.apiKey || (authRequest.credentials && authRequest.credentials.apiKey);
    
    if (!token && apiKey && device.apiKey) {
      const hashedKey = this.hashApiKey(apiKey);
      if (hashedKey === device.apiKey) {
        token = this.generateJWT(device);
        return { success: true, token, decoded: jwt.verify(token, this.jwtSecret) };
      } else {
        return { success: false, reason: 'invalid_credentials', error: 'Invalid API key' };
      }
    }
    
    if (!token) {
      return { success: false, reason: 'invalid_credentials', error: 'Token required' };
    }
    
    try {
      const decoded = jwt.verify(token, this.jwtSecret);
      
      if (decoded.deviceId !== device.deviceId) {
        return { success: false, reason: 'invalid_credentials', error: 'Token device mismatch' };
      }
      
      if (decoded.exp * 1000 < Date.now() + this.tokenRefreshThreshold) {
        this.emit('token:needs_refresh', { deviceId: device.deviceId, token });
      }
      
      return { success: true, decoded };
    } catch (error) {
      return { success: false, reason: 'invalid_credentials', error: `Invalid token: ${error.message}` };
    }
  }

  authenticateAPIKey(authRequest, device) {
    const apiKey = authRequest.apiKey || (authRequest.credentials && authRequest.credentials.apiKey);
    if (!apiKey) {
      return { success: false, reason: 'invalid_credentials', error: 'API key required' };
    }
    
    const hashedKey = this.hashApiKey(apiKey);
    if (hashedKey !== device.apiKey) {
      return { success: false, reason: 'invalid_credentials', error: 'Invalid API key' };
    }
    
    return { success: true };
  }

  authenticateChallengeResponse(authRequest, device) {
    const { challengeId, response } = authRequest;
    
    if (!challengeId) {
      return this.generateChallenge(device);
    }
    
    const challenge = this.pendingChallenges.get(challengeId);
    if (!challenge) {
      return { success: false, error: 'Challenge not found or expired' };
    }
    
    if (challenge.deviceId !== device.deviceId) {
      return { success: false, error: 'Challenge device mismatch' };
    }
    
    if (challenge.expiresAt < Date.now()) {
      this.pendingChallenges.delete(challengeId);
      return { success: false, error: 'Challenge expired' };
    }
    
    const expectedResponse = crypto.createHmac('sha256', challenge.secret)
      .update(challenge.nonce)
      .digest('hex');
    
    this.pendingChallenges.delete(challengeId);
    
    if (response === expectedResponse) {
      return { success: true };
    }
    
    return { success: false, error: 'Invalid challenge response' };
  }

  generateChallenge(device) {
    const challengeId = uuidv4();
    const nonce = crypto.randomBytes(32).toString('hex');
    const secret = crypto.randomBytes(64).toString('hex');
    
    const challenge = {
      challengeId,
      deviceId: device.deviceId,
      nonce,
      secret,
      expiresAt: Date.now() + this.challengeTimeout
    };
    
    this.pendingChallenges.set(challengeId, challenge);
    
    return {
      success: false,
      challengeRequired: true,
      challengeId,
      nonce,
      algorithm: 'HMAC-SHA256'
    };
  }

  generateJWT(device, customClaims = {}) {
    const now = Date.now();
    const claims = {
      sub: device.deviceId,
      deviceId: device.deviceId,
      deviceType: device.deviceType,
      securityLevel: device.securityLevel,
      permissions: device.permissions,
      iat: Math.floor(now / 1000),
      ...customClaims
    };
    
    return jwt.sign(claims, this.jwtSecret, { expiresIn: this.jwtExpiresIn });
  }

  refreshToken(oldToken) {
    try {
      const decoded = jwt.verify(oldToken, this.jwtSecret, { ignoreExpiration: true });
      const device = this.authorizedDevices.get(decoded.deviceId);
      
      if (!device || device.status !== 'active') {
        return { success: false, error: 'Device not found or inactive' };
      }
      
      const newToken = this.generateJWT(device);
      this.revokeToken(oldToken);
      
      this.emit('token:refreshed', { deviceId: device.deviceId });
      return { success: true, token: newToken };
    } catch (error) {
      return { success: false, error: `Invalid token: ${error.message}` };
    }
  }

  createSession(device, authRequest) {
    const sessionId = uuidv4();
    const token = this.generateJWT(device);
    const now = Date.now();
    
    const session = {
      sessionId,
      deviceId: device.deviceId,
      token,
      createdAt: now,
      expiresAt: now + 60 * 60 * 1000,
      lastActivity: now,
      sourceIp: authRequest.sourceIp,
      userAgent: authRequest.userAgent,
      permissions: device.permissions,
      securityLevel: device.securityLevel
    };
    
    this.activeTokens.set(token, session);
    this.stats.activeSessions = this.activeTokens.size;
    
    return session;
  }

  validateToken(token) {
    try {
      const decoded = jwt.verify(token, this.jwtSecret);
      const session = this.activeTokens.get(token);
      
      if (!session) {
        return { valid: false, error: 'Token not found or revoked' };
      }
      
      if (session.expiresAt < Date.now()) {
        this.activeTokens.delete(token);
        this.stats.activeSessions = this.activeTokens.size;
        return { valid: false, error: 'Session expired' };
      }
      
      session.lastActivity = Date.now();
      
      return {
        valid: true,
        decoded,
        session,
        device: this.authorizedDevices.get(decoded.deviceId)
      };
    } catch (error) {
      return { valid: false, error: `Invalid token: ${error.message}` };
    }
  }

  revokeToken(token) {
    if (this.activeTokens.has(token)) {
      this.activeTokens.delete(token);
      this.stats.revokedTokens++;
      this.stats.activeSessions = this.activeTokens.size;
      this.emit('token:revoked', { token });
      return true;
    }
    return false;
  }

  revokeAllDeviceTokens(deviceId) {
    let count = 0;
    for (const [token, session] of this.activeTokens) {
      if (session.deviceId === deviceId) {
        this.activeTokens.delete(token);
        count++;
      }
    }
    this.stats.revokedTokens += count;
    this.stats.activeSessions = this.activeTokens.size;
    return count;
  }

  recordFailedAttempt(deviceId) {
    const attempts = (this.failedAttempts.get(deviceId) || 0) + 1;
    this.failedAttempts.set(deviceId, attempts);
    
    if (attempts >= this.maxAuthenticationAttempts) {
      this.lockDevice(deviceId);
    }
  }

  clearFailedAttempts(deviceId) {
    this.failedAttempts.delete(deviceId);
  }

  lockDevice(deviceId) {
    this.lockedDevices.set(deviceId, {
      lockedAt: Date.now(),
      expiresAt: Date.now() + this.lockoutDuration
    });
    this.revokeAllDeviceTokens(deviceId);
    this.stats.lockedAccounts++;
    this.emit('device:locked', { deviceId, duration: this.lockoutDuration });
  }

  unlockDevice(deviceId) {
    this.lockedDevices.delete(deviceId);
    this.clearFailedAttempts(deviceId);
    this.emit('device:unlocked', { deviceId });
  }

  isLockedOut(deviceId) {
    const lock = this.lockedDevices.get(deviceId);
    if (!lock) return false;
    
    if (lock.expiresAt < Date.now()) {
      this.unlockDevice(deviceId);
      return false;
    }
    
    return true;
  }

  getLockoutRemaining(deviceId) {
    const lock = this.lockedDevices.get(deviceId);
    if (!lock) return 0;
    return Math.max(0, lock.expiresAt - Date.now());
  }

  checkPermission(deviceId, permission) {
    const device = this.authorizedDevices.get(deviceId);
    if (!device) return false;
    return device.permissions.includes(permission) || device.permissions.includes('*');
  }

  heartbeat(deviceId) {
    const device = this.authorizedDevices.get(deviceId);
    if (device) {
      device.lastSeen = Date.now();
      return true;
    }
    return false;
  }

  getDevice(deviceId) {
    return this.authorizedDevices.get(deviceId);
  }

  getAllDevices() {
    return Array.from(this.authorizedDevices.values());
  }

  getActiveSessions() {
    return Array.from(this.activeTokens.values());
  }

  getStats() {
    return {
      ...this.stats,
      registeredDevices: this.authorizedDevices.size,
      activeSessions: this.activeTokens.size,
      pendingChallenges: this.pendingChallenges.size,
      lockedDevices: this.lockedDevices.size,
      failedAttempts: this.failedAttempts.size
    };
  }

  startCleanupTimer() {
    setInterval(() => {
      const now = Date.now();
      
      for (const [challengeId, challenge] of this.pendingChallenges) {
        if (challenge.expiresAt < now) {
          this.pendingChallenges.delete(challengeId);
        }
      }
      
      for (const [token, session] of this.activeTokens) {
        if (session.expiresAt < now) {
          this.activeTokens.delete(token);
        }
      }
      
      for (const [deviceId, lock] of this.lockedDevices) {
        if (lock.expiresAt < now) {
          this.unlockDevice(deviceId);
        }
      }
      
      this.stats.activeSessions = this.activeTokens.size;
    }, 60000);
  }

  shutdown() {
    this.removeAllListeners();
    this.logger.info(`Device Authenticator ${this.authId} shutdown`);
  }
}

module.exports = {
  DeviceAuthenticator,
  AUTH_MODES,
  DEVICE_TYPES,
  SECURITY_LEVELS
};
