const { DeviceAuthenticator, AUTH_MODES, DEVICE_TYPES, SECURITY_LEVELS } = require('../src/security/DeviceAuthenticator');
const { DataEncryption, ENCRYPTION_ALGORITHMS } = require('../src/security/DataEncryption');
const { DoSProtection, PROTECTION_MODES, THREAT_LEVELS } = require('../src/security/DoSProtection');
const { NetworkSliceManager, SLICE_TYPES, SLICE_STATUS, SLA_PARAMETERS } = require('../src/slicing/NetworkSliceManager');
const { SliceAutoScaler, SCALING_POLICIES, SCALING_ACTIONS } = require('../src/slicing/SliceAutoScaler');
const MECServer = require('../src/index');

const pino = require('pino');
const logger = pino({ level: 'silent' });

describe('Zero Trust Security Architecture', () => {
  describe('Device Authentication', () => {
    let authenticator;

    beforeEach(() => {
      authenticator = new DeviceAuthenticator({
        authId: 'test-auth',
        jwtExpiresIn: '1h',
        maxAuthenticationAttempts: 3,
        lockoutDuration: 60000,
        logger
      });
    });

    test('should register device with JWT authentication', () => {
      const result = authenticator.registerDevice({
        deviceId: 'sensor-001',
        deviceType: DEVICE_TYPES.INDUSTRIAL_SENSOR,
        authMode: AUTH_MODES.JWT_TOKEN,
        securityLevel: SECURITY_LEVELS.MEDIUM,
        credentials: { apiKey: 'test-key-123' },
        permissions: ['data:read', 'data:write']
      });

      expect(result.success).toBe(true);
      expect(result.deviceId).toBe('sensor-001');
      expect(result.authMode).toBe(AUTH_MODES.JWT_TOKEN);
    });

    test('should authenticate device and return JWT token', () => {
      authenticator.registerDevice({
        deviceId: 'sensor-001',
        deviceType: DEVICE_TYPES.INDUSTRIAL_SENSOR,
        authMode: AUTH_MODES.JWT_TOKEN,
        securityLevel: SECURITY_LEVELS.MEDIUM,
        credentials: { apiKey: 'test-key-123' },
        permissions: ['data:read', 'data:write']
      });

      const authResult = authenticator.authenticate({
        deviceId: 'sensor-001',
        authMode: AUTH_MODES.JWT_TOKEN,
        credentials: { apiKey: 'test-key-123' }
      });

      expect(authResult.success).toBe(true);
      expect(authResult.token).toBeDefined();
      expect(authResult.device.deviceId).toBe('sensor-001');
    });

    test('should reject invalid credentials', () => {
      authenticator.registerDevice({
        deviceId: 'sensor-001',
        deviceType: DEVICE_TYPES.INDUSTRIAL_SENSOR,
        authMode: AUTH_MODES.JWT_TOKEN,
        securityLevel: SECURITY_LEVELS.MEDIUM,
        credentials: { apiKey: 'test-key-123' }
      });

      const authResult = authenticator.authenticate({
        deviceId: 'sensor-001',
        authMode: AUTH_MODES.JWT_TOKEN,
        credentials: { apiKey: 'wrong-key' }
      });

      expect(authResult.success).toBe(false);
      expect(authResult.reason).toBe('invalid_credentials');
    });

    test('should validate JWT token', () => {
      authenticator.registerDevice({
        deviceId: 'sensor-001',
        deviceType: DEVICE_TYPES.INDUSTRIAL_SENSOR,
        authMode: AUTH_MODES.JWT_TOKEN,
        securityLevel: SECURITY_LEVELS.MEDIUM,
        credentials: { apiKey: 'test-key-123' }
      });

      const authResult = authenticator.authenticate({
        deviceId: 'sensor-001',
        authMode: AUTH_MODES.JWT_TOKEN,
        credentials: { apiKey: 'test-key-123' }
      });

      const validation = authenticator.validateToken(authResult.token);
      expect(validation.valid).toBe(true);
      expect(validation.device.deviceId).toBe('sensor-001');
    });

    test('should lock account after failed attempts', () => {
      authenticator.registerDevice({
        deviceId: 'sensor-001',
        deviceType: DEVICE_TYPES.INDUSTRIAL_SENSOR,
        authMode: AUTH_MODES.JWT_TOKEN,
        securityLevel: SECURITY_LEVELS.MEDIUM,
        credentials: { apiKey: 'test-key-123' }
      });

      for (let i = 0; i < 3; i++) {
        authenticator.authenticate({
          deviceId: 'sensor-001',
          authMode: AUTH_MODES.JWT_TOKEN,
          credentials: { apiKey: 'wrong-key' }
        });
      }

      const authResult = authenticator.authenticate({
        deviceId: 'sensor-001',
        authMode: AUTH_MODES.JWT_TOKEN,
        credentials: { apiKey: 'test-key-123' }
      });

      expect(authResult.success).toBe(false);
      expect(authResult.reason).toBe('account_locked');
    });

    test('should support mTLS authentication', () => {
      const cert = '-----BEGIN CERTIFICATE-----\ntest-cert\n-----END CERTIFICATE-----';
      const result = authenticator.registerDevice({
        deviceId: 'plc-001',
        deviceType: DEVICE_TYPES.PLC,
        authMode: AUTH_MODES.MUTUAL_TLS,
        securityLevel: SECURITY_LEVELS.HIGH,
        certificate: cert
      });

      expect(result.success).toBe(true);
      expect(result.certificateFingerprint).toBeDefined();
    });
  });

  describe('Data Encryption', () => {
    let encryption;

    beforeEach(() => {
      encryption = new DataEncryption({
        encryptionId: 'test-enc',
        defaultAlgorithm: ENCRYPTION_ALGORITHMS.AES_256_GCM,
        keyRotationInterval: 3600000,
        logger
      });
    });

    test('should encrypt and decrypt data with AES-256-GCM', () => {
      const plaintext = 'sensitive industrial data: temperature=250, pressure=100';
      
      const encrypted = encryption.encrypt(plaintext);
      expect(encrypted.success).toBe(true);
      expect(encrypted.ciphertext).toBeDefined();
      expect(encrypted.iv).toBeDefined();
      expect(encrypted.tag).toBeDefined();
      expect(encrypted.algorithm).toBe(ENCRYPTION_ALGORITHMS.AES_256_GCM);

      const decrypted = encryption.decrypt({
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv,
        tag: encrypted.tag
      }, { keyId: encrypted.keyId });

      expect(decrypted.success).toBe(true);
      expect(decrypted.plaintext.toString()).toBe(plaintext);
    });

    test('should support ChaCha20-Poly1305 algorithm', () => {
      const plaintext = 'motion control command: position=45.5, velocity=100';
      
      const encrypted = encryption.encrypt(plaintext, {
        algorithm: ENCRYPTION_ALGORITHMS.CHACHA20_POLY1305
      });

      expect(encrypted.success).toBe(true);
      expect(encrypted.algorithm).toBe(ENCRYPTION_ALGORITHMS.CHACHA20_POLY1305);

      const decrypted = encryption.decrypt({
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv,
        tag: encrypted.tag
      }, { keyId: encrypted.keyId, algorithm: ENCRYPTION_ALGORITHMS.CHACHA20_POLY1305 });

      expect(decrypted.success).toBe(true);
      expect(decrypted.plaintext.toString()).toBe(plaintext);
    });

    test('should detect tampered data', () => {
      const plaintext = 'safe data';
      const encrypted = encryption.encrypt(plaintext);

      const tamperedCiphertext = Buffer.from(encrypted.ciphertext);
      tamperedCiphertext[0] ^= 0xFF;

      const decrypted = encryption.decrypt({
        ciphertext: tamperedCiphertext,
        iv: encrypted.iv,
        tag: encrypted.tag
      }, { keyId: encrypted.keyId });

      expect(decrypted.success).toBe(false);
      expect(decrypted.reason).toBe('decryption_failed');
    });

    test('should rotate encryption key', () => {
      encryption.rotateKey('default');
      const metadata = encryption.getKeyMetadata('default');
      expect(metadata).toBeDefined();
      expect(metadata.rotationCount).toBeGreaterThan(0);
    });

    test('should create and use session keys', () => {
      const sessionKey = encryption.createSessionKey('device-001', 'server-001');
      expect(sessionKey).toBeDefined();
      expect(sessionKey.keyId).toBeDefined();
      expect(sessionKey.expiresAt).toBeGreaterThan(Date.now());

      const plaintext = 'session-specific data';
      const encrypted = encryption.encrypt(plaintext, { keyId: sessionKey.keyId });
      expect(encrypted.success).toBe(true);
    });

    test('should verify digital signature', () => {
      const data = 'important configuration';
      const signature = encryption.sign(data);
      expect(signature).toBeDefined();

      const verification = encryption.verifySignature(data, signature);
      expect(verification).toBe(true);

      const tamperedData = 'tampered configuration';
      const badVerification = encryption.verifySignature(tamperedData, signature);
      expect(badVerification).toBe(false);
    });
  });

  describe('DoS Protection', () => {
    let dosProtection;

    beforeEach(() => {
      dosProtection = new DoSProtection({
        protectionId: 'test-dos',
        mode: PROTECTION_MODES.MITIGATE,
        perIpRateLimit: 100,
        perDeviceRateLimit: 50,
        rateLimitWindow: 1000,
        maxConnectionsPerIp: 10,
        maxTotalConnections: 100,
        logger
      });
    });

    test('should allow normal requests', () => {
      const result = dosProtection.checkRequest({
        sourceIp: '192.168.1.1',
        deviceId: 'sensor-001',
        requestSize: 128,
        requestTime: 5,
        headers: {},
        path: '/api/data',
        connectionId: 'conn-001'
      });

      expect(result.allowed).toBe(true);
    });

    test('should block rate-limited IP', () => {
      const sourceIp = '192.168.1.2';
      for (let i = 0; i < 150; i++) {
        dosProtection.checkRequest({
          sourceIp,
          requestSize: 128,
          requestTime: 1,
          headers: {},
          path: '/api/data',
          connectionId: `conn-${i}`
        });
      }

      const result = dosProtection.checkRequest({
        sourceIp,
        requestSize: 128,
        requestTime: 1,
        headers: {},
        path: '/api/data',
        connectionId: 'conn-test'
      });

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe('rate_limit_exceeded');
      expect(result.retryAfter).toBeDefined();
    });

    test('should detect and block flood attacks', () => {
      const sourceIp = '192.168.1.3';
      for (let i = 0; i < 500; i++) {
        dosProtection.checkRequest({
          sourceIp,
          requestSize: 64,
          requestTime: 1,
          headers: {},
          path: '/api/data',
          connectionId: `conn-${i}`
        });
      }

      const stats = dosProtection.getStats();
      expect(stats.blockedRequests).toBeGreaterThan(0);
      expect(stats.threatLevel).not.toBe(THREAT_LEVELS.LOW);
    });

    test('should whitelist trusted IPs', () => {
      const sourceIp = '10.0.0.1';
      dosProtection.whitelistIp(sourceIp);

      for (let i = 0; i < 1000; i++) {
        const result = dosProtection.checkRequest({
          sourceIp,
          requestSize: 128,
          requestTime: 1,
          headers: {},
          path: '/api/data',
          connectionId: `conn-${i}`
        });
        expect(result.allowed).toBe(true);
        expect(result.whitelisted).toBe(true);
      }
    });

    test('should blacklist attacking IPs', () => {
      const sourceIp = '203.0.113.1';
      dosProtection.blacklistIp(sourceIp, 60000);

      const result = dosProtection.checkRequest({
        sourceIp,
        requestSize: 128,
        requestTime: 1,
        headers: {},
        path: '/api/data',
        connectionId: 'conn-test'
      });

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe('ip_blacklisted');
    });

    test('should detect Slowloris attacks', () => {
      const result = dosProtection.checkRequest({
        sourceIp: '192.168.1.4',
        requestSize: 10,
        requestTime: 60000,
        headers: { 'x-slowloris': 'true' },
        path: '/api/data',
        connectionId: 'conn-slow'
      });

      expect(result.allowed).toBe(false);
      expect(result.reason).toBe('slowloris_detected');
    });

    test('should generate attack report', () => {
      const sourceIp = '203.0.113.2';
      for (let i = 0; i < 200; i++) {
        dosProtection.checkRequest({
          sourceIp,
          requestSize: 64,
          requestTime: 1,
          headers: {},
          path: '/api/data',
          connectionId: `conn-${i}`
        });
      }

      const report = dosProtection.getAttackReport();
      expect(report).toBeDefined();
      expect(report.attacksDetected).toBeGreaterThan(0);
      expect(Array.isArray(report.topOffenders)).toBe(true);
    });
  });
});

describe('5G Network Slicing', () => {
  describe('Slice Management', () => {
    let sliceManager;

    beforeEach(() => {
      sliceManager = new NetworkSliceManager({
        managerId: 'test-slice-mgr',
        logger,
        totalResources: {
          cpu: 32,
          memory: 65536,
          bandwidth: 5000
        }
      });
    });

    test('should create default slices for industrial scenarios', () => {
      const slices = sliceManager.createDefaultSlices();
      expect(slices.length).toBe(5);
      
      const sliceTypes = slices.map(s => s.slice.type);
      expect(sliceTypes).toContain(SLICE_TYPES.MOTION_CONTROL);
      expect(sliceTypes).toContain(SLICE_TYPES.VIDEO_SURVEILLANCE);
      expect(sliceTypes).toContain(SLICE_TYPES.GENERAL_DATA);
      expect(sliceTypes).toContain(SLICE_TYPES.VOICE_COMMUNICATION);
      expect(sliceTypes).toContain(SLICE_TYPES.EMERGENCY_SERVICES);
    });

    test('should create motion control slice with strict SLA', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Robotics Line',
        description: 'For assembly robot control'
      });

      expect(result.success).toBe(true);
      expect(result.slice.sla.maxLatency).toBe(1);
      expect(result.slice.sla.reliability).toBe(99.9999);
      expect(result.slice.sla.priority).toBe(1);
      expect(result.slice.sla.qfi).toBe(1);
    });

    test('should create video surveillance slice with high bandwidth', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.VIDEO_SURVEILLANCE,
        name: 'Camera Network'
      });

      expect(result.success).toBe(true);
      expect(result.slice.sla.maxLatency).toBe(50);
      expect(result.slice.sla.minBandwidth).toBe(100);
      expect(result.slice.sla.maxBandwidth).toBe(1000);
    });

    test('should enforce resource allocation limits', () => {
      for (let i = 0; i < 16; i++) {
        sliceManager.createSlice({
          type: SLICE_TYPES.GENERAL_DATA,
          name: `Slice ${i}`
        });
      }

      expect(() => {
        sliceManager.createSlice({
          type: SLICE_TYPES.GENERAL_DATA,
          name: 'Overflow Slice'
        });
      }).toThrow();
    });

    test('should add devices to slices', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      sliceManager.addDeviceToSlice(result.sliceId, 'robot-001');
      sliceManager.addDeviceToSlice(result.sliceId, 'robot-002');
      sliceManager.addDeviceToSlice(result.sliceId, 'conveyor-001');

      const slice = sliceManager.getSlice(result.sliceId);
      expect(slice.deviceCount).toBe(3);
    });

    test('should detect SLA violations', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      for (let i = 0; i < 10; i++) {
        sliceManager.reportSliceMetrics(result.sliceId, {
          timestamp: Date.now(),
          latency: 5,
          throughput: 100,
          packetLoss: 0.001,
          jitter: 0.5
        });
      }

      const violations = sliceManager.getSlaViolations(result.sliceId, 100);
      expect(violations.length).toBeGreaterThan(0);
      expect(violations[0].type).toContain('latency');
    });

    test('should track performance metrics', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      const metrics = [];
      for (let i = 0; i < 60; i++) {
        const metric = {
          timestamp: Date.now() + i * 1000,
          latency: 0.5 + Math.random() * 0.5,
          throughput: 50 + Math.random() * 50,
          packetLoss: 0,
          jitter: 0.05,
          cpuUsage: 40 + Math.random() * 20,
          memoryUsage: 50 + Math.random() * 10,
          bandwidthUsage: 30 + Math.random() * 15,
          activeSessions: 20 + Math.floor(Math.random() * 10)
        };
        metrics.push(metric);
        sliceManager.reportSliceMetrics(result.sliceId, metric);
      }

      const history = sliceManager.getSlicePerformanceHistory(result.sliceId);
      expect(history.length).toBeGreaterThanOrEqual(60);
    });
  });

  describe('Auto Scaling', () => {
    let sliceManager;
    let autoScaler;

    beforeEach(() => {
      sliceManager = new NetworkSliceManager({
        managerId: 'test-slice-mgr',
        logger,
        totalResources: {
          cpu: 64,
          memory: 131072,
          bandwidth: 10000
        }
      });

      autoScaler = new SliceAutoScaler({
        scalerId: 'test-scaler',
        sliceManager,
        logger,
        defaultPolicy: SCALING_POLICIES.CPU_BASED,
        targetCpuUsage: 70,
        targetMemoryUsage: 70,
        scaleUpThreshold: 80,
        scaleDownThreshold: 30,
        cooldownPeriod: 1000
      });
    });

    test('should detect need for scaling up based on CPU usage', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 1,
        maxReplicas: 10
      });

      const scalingDecision = autoScaler.evaluateScaling(result.sliceId, {
        cpuUsage: 90,
        memoryUsage: 60,
        latency: 0.5,
        throughput: 100
      });

      expect(scalingDecision.action).toBe(SCALING_ACTIONS.SCALE_UP);
    });

    test('should detect need for scaling down based on low utilization', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.GENERAL_DATA,
        name: 'Test Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 1,
        maxReplicas: 10
      });

      const scalingDecision = autoScaler.evaluateScaling(result.sliceId, {
        cpuUsage: 20,
        memoryUsage: 25,
        latency: 0.1,
        throughput: 10
      });

      expect(scalingDecision.action).toBe(SCALING_ACTIONS.SCALE_DOWN);
    });

    test('should trigger emergency scaling for critical latency', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.EMERGENCY_SERVICES,
        name: 'Emergency Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 2,
        maxReplicas: 16
      });

      const scalingDecision = autoScaler.evaluateScaling(result.sliceId, {
        cpuUsage: 95,
        memoryUsage: 90,
        latency: 2,
        throughput: 500
      });

      expect(scalingDecision.action).toBe(SCALING_ACTIONS.EMERGENCY_SCALE);
    });

    test('should respect cooldown period', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 1,
        maxReplicas: 10,
        cooldownPeriod: 5000
      });

      autoScaler.forceScaleUp(result.sliceId, 1);

      const scalingDecision = autoScaler.evaluateScaling(result.sliceId, {
        cpuUsage: 90,
        memoryUsage: 60,
        latency: 0.5,
        throughput: 100
      });

      expect(scalingDecision.action).toBe(SCALING_ACTIONS.NO_CHANGE);
      expect(scalingDecision.reason).toContain('cooldown');
    });

    test('should enforce min/max replica limits', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 2,
        maxReplicas: 5
      });

      for (let i = 0; i < 10; i++) {
        autoScaler.forceScaleUp(result.sliceId, 1);
      }

      const status = autoScaler.scalingStatus.get(result.sliceId);
      expect(status.currentReplicas).toBe(5);
    });

    test('should support hybrid scaling policy', () => {
      autoScaler.globalScalingConfig.defaultPolicy = SCALING_POLICIES.HYBRID;

      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 1,
        maxReplicas: 10
      });

      const scalingDecision = autoScaler.evaluateScaling(result.sliceId, {
        cpuUsage: 85,
        memoryUsage: 75,
        latency: 0.5,
        throughput: 200
      });

      expect(scalingDecision.action).toBe(SCALING_ACTIONS.SCALE_UP);
      expect(scalingDecision.factors).toBeDefined();
    });

    test('should provide scaling recommendations', () => {
      const slices = [
        { type: SLICE_TYPES.MOTION_CONTROL, name: 'Motion 1', cpu: 90, memory: 70, latency: 0.8 },
        { type: SLICE_TYPES.VIDEO_SURVEILLANCE, name: 'Video 1', cpu: 25, memory: 30, latency: 10 },
        { type: SLICE_TYPES.GENERAL_DATA, name: 'Data 1', cpu: 50, memory: 55, latency: 50 }
      ];

      for (const s of slices) {
        const result = sliceManager.createSlice({ type: s.type, name: s.name });
        autoScaler.configureSliceScaling(result.sliceId, { enabled: true });
        sliceManager.reportSliceMetrics(result.sliceId, {
          timestamp: Date.now(),
          cpuUsage: s.cpu,
          memoryUsage: s.memory,
          latency: s.latency,
          throughput: 100
        });
      }

      const recommendations = autoScaler.getScalingRecommendations();
      expect(Array.isArray(recommendations)).toBe(true);
      expect(recommendations.length).toBeGreaterThan(0);
    });

    test('should maintain scaling history', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 1,
        maxReplicas: 10,
        cooldownPeriod: 100
      });

      for (let i = 0; i < 3; i++) {
        autoScaler.forceScaleUp(result.sliceId, 1);
        autoScaler.scalingStatus.get(result.sliceId).inCooldown = false;
        autoScaler.scalingStatus.get(result.sliceId).lastScalingTime = 0;
      }

      const history = autoScaler.getScalingHistory(result.sliceId, 100);
      expect(history.length).toBe(3);
      expect(history[0].action).toBe('scale_up');
    });

    test('should predict load for predictive scaling', () => {
      const result = sliceManager.createSlice({
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Test Slice'
      });

      autoScaler.configureSliceScaling(result.sliceId, {
        enabled: true,
        minReplicas: 1,
        maxReplicas: 10
      });

      const now = Date.now();
      for (let i = 0; i < 120; i++) {
        sliceManager.reportSliceMetrics(result.sliceId, {
          timestamp: now - (120 - i) * 1000,
          cpuUsage: 40 + Math.sin(i / 10) * 30,
          memoryUsage: 50 + Math.cos(i / 15) * 20,
          latency: 0.5,
          throughput: 100
        });
      }

      const prediction = autoScaler.predictFutureLoad(result.sliceId, 300000);
      expect(prediction).toBeDefined();
      expect(prediction.predictedCpuUsage).toBeGreaterThan(0);
    });
  });
});

describe('Integrated System Test', () => {
  let mecServer;

  beforeAll(() => {
    mecServer = new MECServer({
      mecId: 'test-mec',
      port: 3001,
      logger,
      securityEnabled: true,
      slicingEnabled: true,
      useEDFScheduler: true,
      ethercatGatewayEnabled: true
    });
  });

  afterAll(() => {
    try {
      mecServer.server.close();
    } catch (e) {}
    try {
      mecServer.sliceAutoScaler.stop();
    } catch (e) {}
    try {
      mecServer.dosProtection.stop();
    } catch (e) {}
  });

  test('should register sensor with authentication and slice allocation', () => {
    const result = mecServer.registerSensor({
      sensorId: 'robot-001',
      type: 'robotics',
      location: 'line-a',
      qosProfile: 'urllc',
      authMode: AUTH_MODES.JWT_TOKEN,
      credentials: { apiKey: 'robot-key-123' }
    });

    expect(result.success).toBe(true);
    expect(result.sensor.sliceId).toBeDefined();
    expect(result.encryption).toBeDefined();
    expect(result.encryption.algorithm).toBe(ENCRYPTION_ALGORITHMS.AES_256_GCM);
  });

  test('should assign motion control sensors to motion control slice', () => {
    const result = mecServer.registerSensor({
      sensorId: 'cnc-001',
      type: 'cnc',
      location: 'line-b',
      qosProfile: 'urllc'
    });

    const slice = mecServer.sliceManager.getSlice(result.sensor.sliceId);
    expect(slice.type).toBe(SLICE_TYPES.MOTION_CONTROL);
    expect(slice.sla.maxLatency).toBe(1);
  });

  test('should assign camera sensors to video surveillance slice', () => {
    const result = mecServer.registerSensor({
      sensorId: 'camera-001',
      type: 'camera',
      location: 'warehouse',
      qosProfile: 'embb'
    });

    const slice = mecServer.sliceManager.getSlice(result.sensor.sliceId);
    expect(slice.type).toBe(SLICE_TYPES.VIDEO_SURVEILLANCE);
    expect(slice.sla.minBandwidth).toBe(100);
  });

  test('should process packets through security pipeline', () => {
    const sensorResult = mecServer.registerSensor({
      sensorId: 'temp-001',
      type: 'temperature',
      location: 'line-a',
      qosProfile: 'urllc'
    });

    const packet = {
      packetId: 'pkt-test',
      sourceIp: '10.0.1.100',
      deviceId: 'temp-001',
      sensorId: 'temp-001',
      payload: '{"temperature": 25.5}',
      payloadSize: 24,
      qfi: 9,
      timestamp: Date.now()
    };

    const result = mecServer.processPacket(packet);
    expect(result.blocked).not.toBe(true);
    expect(result.sliceId).toBeDefined();
  });

  test('should block packets from blacklisted IPs', () => {
    mecServer.dosProtection.blacklistIp('10.0.99.99');

    const packet = {
      packetId: 'pkt-malicious',
      sourceIp: '10.0.99.99',
      deviceId: 'mal-001',
      payload: 'malicious data',
      payloadSize: 100,
      timestamp: Date.now()
    };

    const result = mecServer.processPacket(packet);
    expect(result.blocked).toBe(true);
    expect(result.reason).toBe('ip_blacklisted');
  });

  test('should provide combined stats including security and slicing', () => {
    mecServer.registerSensor({
      sensorId: 'sensor-stat-1',
      type: 'generic',
      location: 'test'
    });

    const stats = mecServer.getCombinedStats();
    expect(stats.security).toBeDefined();
    expect(stats.security.enabled).toBe(true);
    expect(stats.security.authentication).toBeDefined();
    expect(stats.security.dosProtection).toBeDefined();
    expect(stats.slicing).toBeDefined();
    expect(stats.slicing.enabled).toBe(true);
    expect(stats.slicing.sliceManager).toBeDefined();
    expect(stats.slicing.autoScaler).toBeDefined();
  });

  test('should return slice types with SLA parameters', () => {
    const types = Object.entries(SLICE_TYPES).map(([key, value]) => ({
      type: key,
      value,
      sla: SLA_PARAMETERS[value]
    }));
    
    expect(Array.isArray(types)).toBe(true);
    expect(types.length).toBeGreaterThan(0);
    
    const motionControl = types.find(t => t.type === 'MOTION_CONTROL');
    expect(motionControl.sla.maxLatency).toBe(1);
    expect(motionControl.sla.reliability).toBe(99.9999);
  });
});

describe('End-to-End Security Validation', () => {
  test('should provide complete zero trust protection', () => {
    const authenticator = new DeviceAuthenticator({ logger });
    const encryption = new DataEncryption({ logger });
    const dosProtection = new DoSProtection({ logger });

    const deviceResult = authenticator.registerDevice({
      deviceId: 'e2e-device-001',
      deviceType: DEVICE_TYPES.PLC,
      authMode: AUTH_MODES.MUTUAL_TLS,
      securityLevel: SECURITY_LEVELS.HIGH,
      certificate: '-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',
      permissions: ['control:read', 'control:write']
    });

    expect(deviceResult.success).toBe(true);

    const authResult = authenticator.authenticate({
      deviceId: 'e2e-device-001',
      authMode: AUTH_MODES.MUTUAL_TLS,
      certificate: '-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----'
    });

    expect(authResult.success).toBe(true);
    expect(authResult.permissions).toContain('control:write');

    const plaintext = 'PLC control command: set_speed=500';
    const encrypted = encryption.encrypt(plaintext);
    expect(encrypted.success).toBe(true);

    const signature = encryption.sign(encrypted.ciphertext);
    expect(encryption.verifySignature(encrypted.ciphertext, signature)).toBe(true);

    for (let i = 0; i < 10; i++) {
      const request = {
        sourceIp: '10.0.2.50',
        deviceId: 'e2e-device-001',
        requestSize: 256,
        requestTime: 10,
        headers: { Authorization: `Bearer ${authResult.token}` },
        path: '/api/control',
        connectionId: `conn-${i}`
      };

      const dosResult = dosProtection.checkRequest(request);
      expect(dosResult.allowed).toBe(true);
    }

    const decrypted = encryption.decrypt({
      ciphertext: encrypted.ciphertext,
      iv: encrypted.iv,
      tag: encrypted.tag
    }, { keyId: encrypted.keyId });

    expect(decrypted.success).toBe(true);
    expect(decrypted.plaintext.toString()).toBe(plaintext);
  });

  test('should prevent various attack vectors', () => {
    const dosProtection = new DoSProtection({
      logger,
      perIpRateLimit: 100,
      maxConnectionsPerIp: 10
    });

    const attacks = [
      { name: 'SYN Flood', sourceIp: '198.51.100.1', count: 200, size: 64, time: 1 },
      { name: 'HTTP Flood', sourceIp: '203.0.113.1', count: 300, size: 128, time: 1 },
      { name: 'Slowloris', sourceIp: '198.51.100.2', count: 1, size: 10, time: 45000 },
      { name: 'UDP Flood', sourceIp: '203.0.113.2', count: 500, size: 32, time: 1 }
    ];

    for (const attack of attacks) {
      let blocked = 0;
      for (let i = 0; i < attack.count; i++) {
        const result = dosProtection.checkRequest({
          sourceIp: attack.sourceIp,
          requestSize: attack.size,
          requestTime: attack.time,
          headers: {},
          path: '/',
          connectionId: `${attack.name}-${i}`
        });
        if (!result.allowed) blocked++;
      }
      expect(blocked).toBeGreaterThan(0);
      console.log(`  ✓ ${attack.name}: blocked ${blocked}/${attack.count} requests`);
    }

    const report = dosProtection.getAttackReport();
    expect(report.attacksDetected).toBe(4);
    expect(report.threatLevel).toBeGreaterThanOrEqual(THREAT_LEVELS.HIGH);
  });
});

describe('Performance Benchmarks', () => {
  test('encryption/decryption throughput', () => {
    const encryption = new DataEncryption({ logger });
    const dataSize = 1024;
    const iterations = 1000;
    const testData = Buffer.alloc(dataSize, 'X');

    const startTime = Date.now();
    for (let i = 0; i < iterations; i++) {
      const result = encryption.encrypt(testData);
      encryption.decrypt({
        ciphertext: result.ciphertext,
        iv: result.iv,
        tag: result.tag
      }, { keyId: result.keyId });
    }
    const elapsed = Date.now() - startTime;

    const throughput = (dataSize * iterations * 2) / (elapsed / 1000) / 1024 / 1024;
    console.log(`  ✓ Encryption throughput: ${throughput.toFixed(2)} MB/s`);
    console.log(`  ✓ Average latency: ${(elapsed / iterations).toFixed(2)} ms per operation`);

    expect(throughput).toBeGreaterThan(10);
  });

  test('authentication performance', () => {
    const authenticator = new DeviceAuthenticator({ logger });
    const iterations = 1000;

    authenticator.registerDevice({
      deviceId: 'bench-device',
      authMode: AUTH_MODES.JWT_TOKEN,
      credentials: { apiKey: 'bench-key' }
    });

    const startTime = Date.now();
    for (let i = 0; i < iterations; i++) {
      authenticator.authenticate({
        deviceId: 'bench-device',
        authMode: AUTH_MODES.JWT_TOKEN,
        credentials: { apiKey: 'bench-key' }
      });
    }
    const elapsed = Date.now() - startTime;

    console.log(`  ✓ Authentication rate: ${(iterations / (elapsed / 1000)).toFixed(0)} auth/s`);
    expect(iterations / (elapsed / 1000)).toBeGreaterThan(500);
  });

  test('DoS protection latency', () => {
    const dosProtection = new DoSProtection({ logger });
    const iterations = 10000;
    const request = {
      sourceIp: '10.0.0.1',
      deviceId: 'device-001',
      requestSize: 256,
      requestTime: 2,
      headers: {},
      path: '/api/data',
      connectionId: 'conn-bench'
    };

    const startTime = Date.now();
    for (let i = 0; i < iterations; i++) {
      dosProtection.checkRequest(request);
    }
    const elapsed = Date.now() - startTime;

    console.log(`  ✓ DoS check rate: ${(iterations / (elapsed / 1000)).toFixed(0)} checks/s`);
    console.log(`  ✓ Average latency: ${(elapsed / iterations * 1000).toFixed(2)} μs`);
    expect(iterations / (elapsed / 1000)).toBeGreaterThan(10000);
  });

  test('slice management performance', () => {
    const sliceManager = new NetworkSliceManager({ 
      logger,
      totalResources: {
        cpu: 512,
        memory: 1048576,
        bandwidth: 100000
      }
    });
    const iterations = 100;

    const startTime = Date.now();
    for (let i = 0; i < iterations; i++) {
      sliceManager.createSlice({
        type: SLICE_TYPES.GENERAL_DATA,
        name: `bench-slice-${i}`
      });
    }
    const elapsed = Date.now() - startTime;

    console.log(`  ✓ Slice creation rate: ${(iterations / (elapsed / 1000)).toFixed(1)} slices/s`);
    expect(iterations / (elapsed / 1000)).toBeGreaterThan(10);
  });
});
