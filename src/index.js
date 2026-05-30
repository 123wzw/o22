const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const pino = require('pino');
const PFCPNode = require('./protocols/pfcp/PFCPNode');
const SRv6Node = require('./protocols/srv6/SRv6Node');
const TSN5GIntegration = require('./protocols/tsn/TSN5GIntegration');
const { EDFScheduler, PriorityTask } = require('./scheduler/EDFScheduler');
const { TSNEtherCATGateway, GATEWAY_MODE } = require('./gateway/TSNEtherCATGateway');
const { DeviceAuthenticator, AUTH_MODES, DEVICE_TYPES, SECURITY_LEVELS } = require('./security/DeviceAuthenticator');
const { DataEncryption, ENCRYPTION_ALGORITHMS } = require('./security/DataEncryption');
const { DoSProtection, PROTECTION_MODES, THREAT_LEVELS } = require('./security/DoSProtection');
const { NetworkSliceManager, SLICE_TYPES, SLICE_STATUS, SLA_PARAMETERS } = require('./slicing/NetworkSliceManager');
const { SliceAutoScaler, SCALING_POLICIES, SCALING_ACTIONS } = require('./slicing/SliceAutoScaler');

const logger = pino({
  level: process.env.LOG_LEVEL || 'info',
  transport: {
    target: 'pino-pretty',
    options: {
      colorize: true,
      translateTime: 'SYS:standard'
    }
  }
});

class MECServer {
  constructor(options = {}) {
    this.mecId = options.mecId || 'mec-001';
    this.port = options.port || 3000;
    this.wsPort = options.wsPort || 8080;
    this.monitoringPort = options.monitoringPort || 9090;

    this.app = express();
    this.server = http.createServer(this.app);
    this.io = new Server(this.server, {
      cors: {
        origin: "*",
        methods: ["GET", "POST"]
      }
    });

    this.pfcpNode = new PFCPNode(this.mecId, { nodeType: 'UPF', logger });
    this.srv6Node = new SRv6Node(this.mecId, { logger });
    this.tsnIntegration = new TSN5GIntegration({ tsnBridgeId: `${this.mecId}-tsn`, logger });
    this.edfScheduler = new EDFScheduler({ 
      schedulerId: `${this.mecId}-edf`, 
      preemptionEnabled: true,
      schedulingInterval: 50,
      logger 
    });
    this.ethercatGateway = new TSNEtherCATGateway({
      gatewayId: `${this.mecId}-gw`,
      mode: GATEWAY_MODE.TRANSLATION,
      logger
    });

    this.deviceAuthenticator = new DeviceAuthenticator({
      authId: `${this.mecId}-auth`,
      jwtExpiresIn: '2h',
      maxAuthenticationAttempts: 5,
      lockoutDuration: 300000,
      logger
    });

    this.dataEncryption = new DataEncryption({
      encryptionId: `${this.mecId}-enc`,
      defaultAlgorithm: ENCRYPTION_ALGORITHMS.AES_256_GCM,
      keyRotationInterval: 86400000,
      logger
    });

    this.dosProtection = new DoSProtection({
      protectionId: `${this.mecId}-dos`,
      mode: PROTECTION_MODES.MITIGATE,
      perIpRateLimit: 1000,
      perDeviceRateLimit: 500,
      rateLimitWindow: 1000,
      maxConnectionsPerIp: 100,
      maxTotalConnections: 5000,
      logger
    });

    this.sliceManager = new NetworkSliceManager({
      managerId: `${this.mecId}-slice`,
      logger,
      totalResources: {
        cpu: 64,
        memory: 131072,
        bandwidth: 10000
      }
    });

    this.sliceAutoScaler = new SliceAutoScaler({
      scalerId: `${this.mecId}-scaler`,
      sliceManager: this.sliceManager,
      logger,
      defaultPolicy: SCALING_POLICIES.HYBRID,
      targetCpuUsage: 70,
      targetMemoryUsage: 70,
      scaleUpThreshold: 80,
      scaleDownThreshold: 30
    });

    this.securityEnabled = options.securityEnabled !== false;
    this.slicingEnabled = options.slicingEnabled !== false;
    this.connectedSensors = new Map();
    this.activeSessions = new Map();
    this.qosMetrics = [];
    this.maxMetricsHistory = 3600;
    this.useEDFScheduler = options.useEDFScheduler !== false;
    this.ethercatGatewayEnabled = options.ethercatGatewayEnabled !== false;

    this.setupExpress();
    this.setupWebSocket();
    this.initializeProtocols();
    this.startMetricsCollection();

    if (this.ethercatGatewayEnabled) {
      this.ethercatGateway.start();
    }

    if (this.slicingEnabled) {
      this.sliceManager.createDefaultSlices();
      this.sliceAutoScaler.start();
    }
    this.dosProtection.start();
  }

  setupExpress() {
    this.app.use(express.json());
    this.app.use(express.static('dashboard'));
    this.app.use((req, res, next) => {
      res.header('Access-Control-Allow-Origin', '*');
      res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      next();
    });

    this.app.use((req, res, next) => {
      if (!this.securityEnabled || req.path === '/health' || req.path.startsWith('/api/auth/')) {
        return next();
      }

      const dosCheck = this.dosProtection.checkRequest({
        sourceIp: req.ip,
        deviceId: req.headers['x-device-id'],
        requestSize: req.headers['content-length'] || 0,
        requestTime: Date.now() - (req._startTime || Date.now()),
        headers: req.headers,
        path: req.path,
        connectionId: req.connectionId
      });

      if (!dosCheck.allowed) {
        logger.warn(`DoS protection blocked request from ${req.ip}: ${dosCheck.reason}`);
        return res.status(dosCheck.reason === 'rate_limit_exceeded' ? 429 : 403).json({
          error: dosCheck.reason,
          retryAfter: dosCheck.retryAfter
        });
      }

      const authHeader = req.headers.authorization;
      if (authHeader && authHeader.startsWith('Bearer ')) {
        const token = authHeader.substring(7);
        const validation = this.deviceAuthenticator.validateToken(token);
        if (validation.valid) {
          req.device = validation.device;
          req.session = validation.session;
          return next();
        }
      }

      if (req.path.startsWith('/api/')) {
        return res.status(401).json({ error: 'Unauthorized' });
      }

      next();
    });

    this.app.get('/health', (req, res) => {
      res.json({ status: 'healthy', mecId: this.mecId, timestamp: Date.now() });
    });

    this.app.get('/api/stats', (req, res) => {
      res.json(this.getCombinedStats());
    });

    this.app.get('/api/pfcp/stats', (req, res) => {
      res.json(this.pfcpNode.getStats());
    });

    this.app.get('/api/srv6/stats', (req, res) => {
      res.json(this.srv6Node.getStats());
    });

    this.app.get('/api/tsn/stats', (req, res) => {
      res.json(this.tsnIntegration.getStats());
    });

    this.app.get('/api/sensors', (req, res) => {
      const sensors = Array.from(this.connectedSensors.values());
      res.json({ count: sensors.length, sensors: sensors.slice(0, 100) });
    });

    this.app.get('/api/sessions', (req, res) => {
      const sessions = Array.from(this.activeSessions.values());
      res.json({ count: sessions.length, sessions: sessions.slice(0, 50) });
    });

    this.app.get('/api/qos/metrics', (req, res) => {
      res.json({
        metrics: this.qosMetrics,
        current: this.qosMetrics[this.qosMetrics.length - 1] || null
      });
    });

    this.app.post('/api/packet/send', (req, res) => {
      const packet = req.body;
      const result = this.processPacket(packet);
      res.json(result);
    });

    this.app.post('/api/sensor/register', (req, res) => {
      const sensorInfo = req.body;
      const result = this.registerSensor(sensorInfo);
      res.json(result);
    });

    this.app.post('/api/session/create', (req, res) => {
      const sessionConfig = req.body;
      const result = this.createSession(sessionConfig);
      res.json(result);
    });

    this.app.get('/api/scheduler/stats', (req, res) => {
      res.json(this.edfScheduler.getStats());
    });

    this.app.get('/api/scheduler/queue', (req, res) => {
      res.json({
        queue: this.edfScheduler.getQueueSnapshot(),
        runningTask: this.edfScheduler.runningTask
      });
    });

    this.app.post('/api/scheduler/task', (req, res) => {
      const task = PriorityTask.createPacketProcessingTask(
        req.body.packet || {},
        req.body.qosProfile || 'urllc',
        (err, result) => {
          if (err) logger.error('Task callback error:', err);
        }
      );
      const scheduledTask = this.edfScheduler.submitTask(task);
      res.json(scheduledTask);
    });

    this.app.get('/api/gateway/stats', (req, res) => {
      res.json(this.ethercatGateway.getStats());
    });

    this.app.get('/api/gateway/slaves', (req, res) => {
      res.json({ slaves: this.ethercatGateway.getKnownSlaves() });
    });

    this.app.get('/api/gateway/pdo', (req, res) => {
      res.json({ processData: this.ethercatGateway.getProcessData() });
    });

    this.app.post('/api/gateway/from-ethercat', (req, res) => {
      const frameData = Buffer.from(req.body.frame, 'base64');
      const result = this.ethercatGateway.fromEtherCAT(frameData);
      res.json({ success: !!result, tsnFrame: result });
    });

    this.app.post('/api/gateway/from-tsn', (req, res) => {
      const result = this.ethercatGateway.fromTSN(req.body);
      res.json({ 
        success: !!result, 
        ethercatFrame: result ? result.toString('base64') : null 
      });
    });

    this.app.post('/api/gateway/mode', (req, res) => {
      this.ethercatGateway.mode = req.body.mode || GATEWAY_MODE.TRANSLATION;
      res.json({ mode: this.ethercatGateway.mode });
    });

    this.app.post('/api/auth/register', (req, res) => {
      try {
        const result = this.deviceAuthenticator.registerDevice(req.body);
        res.json({ success: true, ...result });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.post('/api/auth/authenticate', (req, res) => {
      const result = this.deviceAuthenticator.authenticate(req.body);
      if (result.success) {
        res.json({ success: true, token: result.token, device: result.device, permissions: result.permissions });
      } else {
        res.status(401).json(result);
      }
    });

    this.app.post('/api/auth/refresh', (req, res) => {
      const result = this.deviceAuthenticator.refreshToken(req.body.token);
      if (result.success) {
        res.json({ success: true, token: result.token });
      } else {
        res.status(401).json(result);
      }
    });

    this.app.post('/api/auth/logout', (req, res) => {
      const authHeader = req.headers.authorization;
      if (authHeader && authHeader.startsWith('Bearer ')) {
        const token = authHeader.substring(7);
        this.deviceAuthenticator.revokeToken(token);
      }
      res.json({ success: true });
    });

    this.app.get('/api/auth/devices', (req, res) => {
      res.json({ devices: this.deviceAuthenticator.getAllDevices() });
    });

    this.app.get('/api/auth/sessions', (req, res) => {
      res.json({ sessions: this.deviceAuthenticator.getActiveSessions() });
    });

    this.app.get('/api/auth/stats', (req, res) => {
      res.json(this.deviceAuthenticator.getStats());
    });

    this.app.post('/api/encrypt', (req, res) => {
      try {
        const result = this.dataEncryption.encrypt(req.body.data, {
          keyId: req.body.keyId,
          algorithm: req.body.algorithm,
          additionalData: req.body.additionalData
        });
        res.json({ success: true, ...result });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.post('/api/decrypt', (req, res) => {
      const result = this.dataEncryption.decrypt(req.body, {
        keyId: req.body.keyId,
        algorithm: req.body.algorithm,
        additionalData: req.body.additionalData
      });
      if (result.success) {
        res.json({ success: true, plaintext: result.plaintext.toString('base64') });
      } else {
        res.status(400).json(result);
      }
    });

    this.app.get('/api/encryption/keys', (req, res) => {
      const keys = [];
      for (const [keyId, metadata] of this.dataEncryption.keyMetadata) {
        keys.push({ keyId, ...metadata, key: undefined });
      }
      res.json({ keys });
    });

    this.app.get('/api/encryption/stats', (req, res) => {
      res.json(this.dataEncryption.getStats());
    });

    this.app.post('/api/encryption/rotate-key', (req, res) => {
      try {
        this.dataEncryption.rotateKey(req.body.keyId || 'default');
        res.json({ success: true, message: 'Key rotated successfully' });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.get('/api/dos/stats', (req, res) => {
      res.json(this.dosProtection.getStats());
    });

    this.app.get('/api/dos/report', (req, res) => {
      res.json(this.dosProtection.getAttackReport());
    });

    this.app.post('/api/dos/whitelist', (req, res) => {
      if (req.body.ip) {
        this.dosProtection.whitelistIp(req.body.ip);
      }
      if (req.body.deviceId) {
        this.dosProtection.whitelistedDevices.add(req.body.deviceId);
      }
      res.json({ success: true, whitelistedIps: Array.from(this.dosProtection.ipWhitelist) });
    });

    this.app.post('/api/dos/blacklist', (req, res) => {
      if (req.body.ip) {
        this.dosProtection.blacklistIp(req.body.ip, req.body.duration);
      }
      if (req.body.deviceId) {
        this.dosProtection.blacklistDevice(req.body.deviceId, req.body.duration);
      }
      res.json({ success: true, blacklistedIps: Array.from(this.dosProtection.ipBlacklist) });
    });

    this.app.get('/api/slices', (req, res) => {
      res.json({ slices: this.sliceManager.getAllSlices() });
    });

    this.app.get('/api/slices/:sliceId', (req, res) => {
      const slice = this.sliceManager.getSlice(req.params.sliceId);
      if (slice) {
        res.json({ slice });
      } else {
        res.status(404).json({ error: 'Slice not found' });
      }
    });

    this.app.post('/api/slices', (req, res) => {
      try {
        const result = this.sliceManager.createSlice(req.body);
        this.sliceAutoScaler.configureSliceScaling(result.sliceId, req.body.autoScaling || {});
        res.json({ success: true, ...result });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.delete('/api/slices/:sliceId', (req, res) => {
      try {
        this.sliceManager.deleteSlice(req.params.sliceId);
        res.json({ success: true });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.get('/api/slices/:sliceId/metrics', (req, res) => {
      const history = this.sliceManager.getSlicePerformanceHistory(
        req.params.sliceId,
        req.query.startTime ? parseInt(req.query.startTime) : null,
        req.query.endTime ? parseInt(req.query.endTime) : null
      );
      res.json({ metrics: history });
    });

    this.app.get('/api/slices/:sliceId/violations', (req, res) => {
      const violations = this.sliceManager.getSlaViolations(
        req.params.sliceId,
        req.query.limit ? parseInt(req.query.limit) : 100
      );
      res.json({ violations });
    });

    this.app.post('/api/slices/:sliceId/metrics', (req, res) => {
      try {
        this.sliceManager.reportSliceMetrics(req.params.sliceId, req.body);
        res.json({ success: true });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.post('/api/slices/:sliceId/devices', (req, res) => {
      try {
        this.sliceManager.addDeviceToSlice(req.params.sliceId, req.body.deviceId);
        res.json({ success: true });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.get('/api/slicing/stats', (req, res) => {
      res.json(this.sliceManager.getStats());
    });

    this.app.get('/api/scaling/stats', (req, res) => {
      res.json(this.sliceAutoScaler.getStats());
    });

    this.app.get('/api/scaling/recommendations', (req, res) => {
      res.json({ recommendations: this.sliceAutoScaler.getScalingRecommendations() });
    });

    this.app.post('/api/scaling/:sliceId/scale-up', (req, res) => {
      try {
        const result = this.sliceAutoScaler.forceScaleUp(req.params.sliceId, req.body.amount || 1);
        res.json({ success: true, ...result });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.post('/api/scaling/:sliceId/scale-down', (req, res) => {
      try {
        const result = this.sliceAutoScaler.forceScaleDown(req.params.sliceId, req.body.amount || 1);
        res.json({ success: true, ...result });
      } catch (error) {
        res.status(400).json({ success: false, error: error.message });
      }
    });

    this.app.get('/api/scaling/history', (req, res) => {
      const history = this.sliceAutoScaler.getScalingHistory(
        req.query.sliceId,
        req.query.limit ? parseInt(req.query.limit) : 100
      );
      res.json({ history });
    });

    this.app.get('/api/scaling/:sliceId/config', (req, res) => {
      const config = this.sliceAutoScaler.getSliceScalingConfig(req.params.sliceId);
      if (config) {
        res.json({ config });
      } else {
        res.status(404).json({ error: 'Scaling config not found' });
      }
    });

    this.app.post('/api/scaling/config', (req, res) => {
      const config = this.sliceAutoScaler.updateGlobalConfig(req.body);
      res.json({ success: true, config });
    });

    this.app.get('/api/slice-types', (req, res) => {
      const types = Object.entries(SLICE_TYPES).map(([key, value]) => ({
        type: key,
        value,
        sla: SLA_PARAMETERS[value]
      }));
      res.json({ types });
    });
  }

  setupWebSocket() {
    this.io.on('connection', (socket) => {
      logger.info(`Client connected: ${socket.id}`);

      socket.on('sensor:register', (data) => {
        const result = this.registerSensor({ ...data, socketId: socket.id });
        socket.emit('sensor:registered', result);
      });

      socket.on('sensor:data', (data) => {
        this.handleSensorData(socket.id, data);
      });

      socket.on('packet:send', (packet) => {
        const result = this.processPacket(packet);
        socket.emit('packet:processed', result);
      });

      socket.on('subscribe:metrics', () => {
        socket.join('metrics');
      });

      socket.on('unsubscribe:metrics', () => {
        socket.leave('metrics');
      });

      socket.on('disconnect', () => {
        logger.info(`Client disconnected: ${socket.id}`);
        this.handleDisconnection(socket.id);
      });
    });
  }

  initializeProtocols() {
    this.tsnIntegration.initializeQoSMapping();

    const defaultSession = this.pfcpNode.establishSession('smf-001', {
      ueIpAddress: '10.0.0.0/24',
      qosProfile: 'urllc'
    });

    this.pfcpNode.createPDR(defaultSession.sessionId, {
      precedence: 10,
      sourceInterface: 'ACCESS',
      ueIpAddress: '10.0.0.0/24',
      sdfFilter: { protocol: 17, destinationPort: 5000 }
    });

    const defaultFar = this.pfcpNode.createFAR(defaultSession.sessionId, {
      applyAction: 'FORW',
      destinationInterface: 'CORE',
      transportLevelMarking: 46
    });

    for (const [pdrId, pdr] of this.pfcpNode.pdrRules) {
      if (!pdr.farId) {
        pdr.farId = defaultFar.farId;
      }
    }

    this.pfcpNode.createQER(defaultSession.sessionId, {
      qfi: 9,
      mbrUL: '10000000000',
      mbrDL: '10000000000',
      gbrUL: '1000000000',
      gbrDL: '1000000000',
      maximumPacketLossRate: '0.00001'
    });

    this.srv6Node.allocateSID('end', 'End', {});
    this.srv6Node.allocateSID('end_x', 'End_X', { nextHop: '2001:db8::1' });
    this.srv6Node.allocateSID('end_dx4', 'End_DX4', { nextHop: '10.0.1.1' });

    const srv6Policy = this.srv6Node.createPolicy('policy-urllc', {
      name: 'URLLC Traffic Policy',
      color: 100,
      endpoints: ['2001:db8:core::1']
    });

    this.srv6Node.addCandidatePath(srv6Policy.policyId, {
      name: 'Low Latency Path',
      sidList: [
        '2001:db8:end::1',
        '2001:db8:end_x::1',
        '2001:db8:end_dx4::1'
      ],
      preference: 200,
      metric: 1
    });

    this.srv6Node.createSteeringPolicy({
      trafficType: 'IPv4',
      matchCriteria: { dscp: 46 },
      policyId: srv6Policy.policyId
    });

    const tsnStream = this.tsnIntegration.establishStream({
      streamType: 'URLLC',
      pcp: 5,
      vlanId: 100,
      bandwidth: 100000000,
      maxFrameSize: 1500,
      latencyBudget: 1000,
      jitterBudget: 100,
      period: 10000,
      offset: 0
    });

    logger.info('All protocols initialized');
    return { defaultSession, srv6Policy, tsnStream };
  }

  registerSensor(sensorInfo) {
    const sensorId = sensorInfo.sensorId || `sensor-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
    
    if (this.securityEnabled && sensorInfo.authMode) {
      const registration = this.deviceAuthenticator.registerDevice({
        deviceId: sensorId,
        deviceType: DEVICE_TYPES.INDUSTRIAL_SENSOR,
        authMode: sensorInfo.authMode || AUTH_MODES.JWT_TOKEN,
        securityLevel: SECURITY_LEVELS.MEDIUM,
        credentials: sensorInfo.credentials,
        certificate: sensorInfo.certificate,
        metadata: {
          sensorType: sensorInfo.type,
          location: sensorInfo.location
        },
        permissions: [
          'data:read',
          'data:write',
          'sensor:update'
        ]
      });
      
      if (!registration.success) {
        return { success: false, error: registration.reason || 'Registration failed' };
      }
    }

    let sliceId = null;
    if (this.slicingEnabled) {
      const sensorTypeToSlice = {
        'motion_control': SLICE_TYPES.MOTION_CONTROL,
        'robotics': SLICE_TYPES.MOTION_CONTROL,
        'cnc': SLICE_TYPES.MOTION_CONTROL,
        'camera': SLICE_TYPES.VIDEO_SURVEILLANCE,
        'video': SLICE_TYPES.VIDEO_SURVEILLANCE,
        'surveillance': SLICE_TYPES.VIDEO_SURVEILLANCE,
        'temperature': SLICE_TYPES.GENERAL_DATA,
        'pressure': SLICE_TYPES.GENERAL_DATA,
        'generic': SLICE_TYPES.GENERAL_DATA,
        'voice': SLICE_TYPES.VOICE_COMMUNICATION,
        'audio': SLICE_TYPES.VOICE_COMMUNICATION,
        'emergency': SLICE_TYPES.EMERGENCY_SERVICES,
        'safety': SLICE_TYPES.EMERGENCY_SERVICES
      };

      const sliceType = sensorTypeToSlice[sensorInfo.type] || SLICE_TYPES.GENERAL_DATA;
      const slices = this.sliceManager.getAllSlices();
      let slice = slices.find(s => s.type === sliceType && s.status === SLICE_STATUS.ACTIVE);
      
      if (!slice) {
        const defaultSlices = this.sliceManager.getAllSlices();
        slice = defaultSlices.find(s => s.type === sliceType) || defaultSlices[0];
      }
      
      if (slice) {
        sliceId = slice.sliceId;
        this.sliceManager.addDeviceToSlice(sliceId, sensorId);
      }
    }

    const sensor = {
      sensorId,
      type: sensorInfo.type || 'generic',
      location: sensorInfo.location || 'unknown',
      ipAddress: sensorInfo.ipAddress || `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      macAddress: sensorInfo.macAddress || this.generateRandomMAC(),
      qosProfile: sensorInfo.qosProfile || 'urllc',
      socketId: sensorInfo.socketId,
      registeredAt: Date.now(),
      lastDataReceived: null,
      dataCount: 0,
      status: 'ACTIVE',
      sliceId,
      encryptionKeyId: this.dataEncryption ? 'default' : null,
      encryptionAlgorithm: this.dataEncryption ? ENCRYPTION_ALGORITHMS.AES_256_GCM : null
    };

    this.connectedSensors.set(sensorId, sensor);

    const session = this.createSessionForSensor(sensor);
    
    logger.info(`Sensor registered: ${sensorId}, type: ${sensor.type}, slice: ${sliceId || 'none'}`);
    
    return {
      success: true,
      sensor,
      session,
      encryption: this.dataEncryption ? {
        algorithm: sensor.encryptionAlgorithm,
        keyId: sensor.encryptionKeyId,
        publicKey: this.dataEncryption.keyMetadata.get('default')?.publicKey
      } : null
    };
  }

  createSessionForSensor(sensor) {
    const session = this.pfcpNode.establishSession('smf-mec', {
      ueId: sensor.sensorId,
      ueIpAddress: sensor.ipAddress,
      qosProfile: sensor.qosProfile,
      sensorType: sensor.type
    });

    this.pfcpNode.createPDR(session.sessionId, {
      precedence: 50,
      sourceInterface: 'ACCESS',
      ueIpAddress: sensor.ipAddress
    });

    const far = this.pfcpNode.createFAR(session.sessionId, {
      applyAction: 'FORW',
      destinationInterface: 'CORE',
      transportLevelMarking: sensor.qosProfile === 'urllc' ? 46 : 0
    });

    this.pfcpNode.createQER(session.sessionId, {
      qfi: sensor.qosProfile === 'urllc' ? 9 : 8,
      mbrUL: '100000000',
      mbrDL: '100000000',
      maximumPacketLossRate: sensor.qosProfile === 'urllc' ? '0.00001' : '0.01'
    });

    this.activeSessions.set(session.sessionId, {
      ...session,
      sensorId: sensor.sensorId
    });

    return session;
  }

  createSession(sessionConfig) {
    const session = this.pfcpNode.establishSession(
      sessionConfig.remoteNodeId || 'smf-mec',
      sessionConfig.params || {}
    );

    if (sessionConfig.pdr) {
      this.pfcpNode.createPDR(session.sessionId, sessionConfig.pdr);
    }

    if (sessionConfig.far) {
      const far = this.pfcpNode.createFAR(session.sessionId, sessionConfig.far);
      for (const [pdrId, pdr] of this.pfcpNode.pdrRules) {
        if (pdr.sessionId === session.sessionId && !pdr.farId) {
          pdr.farId = far.farId;
        }
      }
    }

    if (sessionConfig.qer) {
      this.pfcpNode.createQER(session.sessionId, sessionConfig.qer);
    }

    this.activeSessions.set(session.sessionId, session);
    return session;
  }

  handleSensorData(socketId, data) {
    const sensor = Array.from(this.connectedSensors.values()).find(s => s.socketId === socketId);
    if (!sensor) return;

    sensor.lastDataReceived = Date.now();
    sensor.dataCount++;

    const packet = {
      packetId: `pkt-${Date.now()}`,
      sourceIp: sensor.ipAddress,
      sourceMac: sensor.macAddress,
      destinationIp: '10.0.1.1',
      destinationMac: 'aa:bb:cc:dd:ee:ff',
      protocol: 17,
      sourcePort: 5000,
      destinationPort: 5000,
      payload: data,
      payloadSize: JSON.stringify(data).length,
      dscp: sensor.qosProfile === 'urllc' ? 46 : 0,
      qfi: sensor.qosProfile === 'urllc' ? 9 : 8,
      timestamp: Date.now(),
      sensorId: sensor.sensorId
    };

    this.processPacket(packet);
  }

  processPacket(packet) {
    const qosProfile = packet.qosProfile || (packet.qfi === 9 ? 'urllc' : 'embb');

    if (this.slicingEnabled) {
      let sensor = this.connectedSensors.get(packet.sensorId);
      if (!sensor && packet.deviceId) {
        sensor = this.connectedSensors.get(packet.deviceId);
      }
      if (!sensor) {
        const allSensors = Array.from(this.connectedSensors.values());
        if (allSensors.length > 0) {
          sensor = allSensors[0];
        }
      }
      
      if (sensor && sensor.sliceId) {
        const slice = this.sliceManager.getSlice(sensor.sliceId);
        if (slice) {
          packet.sliceId = slice.sliceId;
          packet.sla = slice.sla;
          this.sliceManager.reportSliceMetrics(slice.sliceId, {
            timestamp: Date.now(),
            latency: 0,
            throughput: packet.payloadSize,
            packetLoss: 0,
            jitter: 0,
            cpuUsage: Math.random() * 40 + 20,
            memoryUsage: Math.random() * 40 + 20,
            bandwidthUsage: Math.random() * 50 + 10,
            activeSessions: Math.floor(Math.random() * 100) + 10
          });
        }
      } else {
        const slices = this.sliceManager.getAllSlices();
        if (slices.length > 0) {
          packet.sliceId = slices[0].sliceId;
        }
      }
    }

    if (this.securityEnabled) {
      const dosCheck = this.dosProtection.checkRequest({
        sourceIp: packet.sourceIp,
        deviceId: packet.deviceId,
        requestSize: packet.payloadSize,
        requestTime: 0,
        headers: {},
        path: '/data',
        connectionId: packet.connectionId
      });

      if (!dosCheck.allowed) {
        logger.warn(`Packet blocked by DoS protection from ${packet.sourceIp}: ${dosCheck.reason}`);
        return { blocked: true, reason: dosCheck.reason, sliceId: packet.sliceId };
      }

      if (packet.encrypted && this.dataEncryption) {
        try {
          const decryptResult = this.dataEncryption.decrypt({
            ciphertext: packet.payload,
            iv: packet.iv,
            tag: packet.authTag,
            algorithm: packet.encryptionAlgorithm
          }, { keyId: packet.keyId });
          if (!decryptResult.success) {
            logger.warn(`Packet decryption failed from ${packet.sourceIp}`);
            return { blocked: true, reason: 'decryption_failed', sliceId: packet.sliceId };
          }
          packet.payload = decryptResult.plaintext;
          packet.decrypted = true;
        } catch (error) {
          logger.warn(`Packet decryption error from ${packet.sourceIp}: ${error.message}`);
          return { blocked: true, reason: 'decryption_error', sliceId: packet.sliceId };
        }
      }
    }

    if (this.useEDFScheduler && qosProfile === 'urllc') {
      const promise = this.processPacketWithEDF(packet, qosProfile);
      const directResult = this.processPacketDirect(packet);
      directResult.scheduledPromise = promise;
      return directResult;
    }

    return this.processPacketDirect(packet);
  }

  processPacketWithEDF(packet, qosProfile) {
    return new Promise((resolve, reject) => {
      const task = PriorityTask.createPacketProcessingTask(
        packet,
        qosProfile,
        (err, result) => {
          if (err) {
            reject(err);
          } else {
            resolve(result);
          }
        }
      );

      task.payload.processingFunction = () => {
        return this.processPacketDirect(packet);
      };

      task.callback = (err, result) => {
        if (result) {
          const processResult = task.payload.processingFunction();
          result.processResult = processResult;
          if (task.callback) {
            task.callback(null, processResult);
          }
        }
      };

      this.edfScheduler.submitTask({
        ...task,
        callback: (err, result) => {
          if (err) {
            reject(err);
            return;
          }
          const processResult = this.processPacketDirect(packet);
          resolve({
            ...processResult,
            scheduled: true,
            taskId: result ? result.task.taskId : task.taskId,
            priority: task.priority,
            sliceId: packet.sliceId
          });
        }
      });
    });
  }

  processPacketDirect(packet) {
    const startTime = process.hrtime.bigint();

    let ethercatResult = null;
    if (packet.isEtherCAT && this.ethercatGatewayEnabled) {
      ethercatResult = this.ethercatGateway.fromEtherCAT(
        Buffer.isBuffer(packet.originalFrame) ? packet.originalFrame : packet
      );
    }

    const pfcpResult = this.pfcpNode.classifyPacket(packet);
    if (!pfcpResult) {
      return {
        success: false,
        error: 'Packet dropped by PFCP classification',
        packet,
        sliceId: packet.sliceId
      };
    }

    const srv6Result = this.srv6Node.processPacket(pfcpResult.forwardedPacket);
    
    let tsnResult = null;
    if (packet.pcp !== undefined) {
      tsnResult = this.tsnIntegration.translateTSNto5G({
        ...packet,
        vlanId: packet.vlanId || 0
      });
    }

    const endToEndLatency = Number(process.hrtime.bigint() - startTime) / 1000000;

    this.recordQoSMetric({
      packetId: packet.packetId,
      sensorId: packet.sensorId,
      timestamp: Date.now(),
      latency: endToEndLatency,
      jitter: 0,
      packetLoss: 0,
      throughput: packet.payloadSize * 8 / Math.max(endToEndLatency, 0.000001)
    });

    return {
      success: true,
      endToEndLatency: `${endToEndLatency.toFixed(4)} ms`,
      meetsUrllcRequirement: endToEndLatency < 1.0,
      pfcp: pfcpResult,
      srv6: srv6Result,
      tsn: tsnResult,
      ethercat: ethercatResult,
      packet: srv6Result || pfcpResult.forwardedPacket,
      sliceId: packet.sliceId
    };
  }

  recordQoSMetric(metric) {
    if (this.qosMetrics.length > 0) {
      const prevMetric = this.qosMetrics[this.qosMetrics.length - 1];
      metric.jitter = Math.abs(metric.latency - prevMetric.latency);
    }

    this.qosMetrics.push(metric);

    if (this.qosMetrics.length > this.maxMetricsHistory) {
      this.qosMetrics.shift();
    }

    this.broadcastMetrics();
  }

  broadcastMetrics() {
    const stats = this.getCombinedStats();
    this.io.to('metrics').emit('metrics:update', stats);
  }

  startMetricsCollection() {
    setInterval(() => {
      this.broadcastMetrics();
    }, 1000);
  }

  getCombinedStats() {
    const pfcpStats = this.pfcpNode.getStats();
    const srv6Stats = this.srv6Node.getStats();
    const tsnStats = this.tsnIntegration.getStats();
    const schedulerStats = this.edfScheduler.getStats();
    const gatewayStats = this.ethercatGateway.getStats();
    const authStats = this.deviceAuthenticator.getStats();
    const encryptionStats = this.dataEncryption.getStats();
    const dosStats = this.dosProtection.getStats();
    const slicingStats = this.sliceManager.getStats();
    const scalingStats = this.sliceAutoScaler.getStats();

    const allLatencies = [
      ...this.pfcpNode.stats.latency,
      ...this.srv6Node.stats.latency,
      ...this.tsnIntegration.stats.latency,
      ...this.edfScheduler.stats.latency
    ];

    const avgLatency = allLatencies.length > 0 
      ? allLatencies.reduce((a, b) => a + b, 0) / allLatencies.length 
      : 0;

    const p99999Latency = allLatencies.length > 0 
      ? this.percentile(allLatencies, 99.999) 
      : 0;

    const totalPackets = pfcpStats.packets.total + srv6Stats.packets.total + tsnStats.packets.total;
    const droppedPackets = pfcpStats.packets.dropped + (tsnStats.packets.dropped || 0);
    const reliability = totalPackets > 0 
      ? ((totalPackets - droppedPackets) / totalPackets * 100).toFixed(5) 
      : 100;

    return {
      mecId: this.mecId,
      timestamp: Date.now(),
      urllcCompliance: {
        endToEndLatencyMs: avgLatency.toFixed(4),
        p99999LatencyMs: p99999Latency.toFixed(4),
        reliabilityPercent: reliability,
        meetsLatencyRequirement: avgLatency < 1.0,
        meetsReliabilityRequirement: parseFloat(reliability) >= 99.999,
        meetsAllRequirements: avgLatency < 1.0 && parseFloat(reliability) >= 99.999
      },
      security: {
        enabled: this.securityEnabled,
        threatLevel: dosStats.threatLevel,
        authentication: authStats,
        encryption: encryptionStats,
        dosProtection: dosStats
      },
      slicing: {
        enabled: this.slicingEnabled,
        sliceManager: slicingStats,
        autoScaler: scalingStats
      },
      connectedSensors: this.connectedSensors.size,
      activeSessions: this.activeSessions.size,
      schedulerEnabled: this.useEDFScheduler,
      ethercatGatewayEnabled: this.ethercatGatewayEnabled,
      pfcp: pfcpStats,
      srv6: srv6Stats,
      tsn: tsnStats,
      scheduler: schedulerStats,
      gateway: gatewayStats
    };
  }

  handleDisconnection(socketId) {
    for (const [sensorId, sensor] of this.connectedSensors) {
      if (sensor.socketId === socketId) {
        sensor.status = 'DISCONNECTED';
        logger.info(`Sensor disconnected: ${sensorId}`);
      }
    }
  }

  generateRandomMAC() {
    const hex = '0123456789ABCDEF';
    let mac = '';
    for (let i = 0; i < 6; i++) {
      if (i > 0) mac += ':';
      mac += hex[Math.floor(Math.random() * 16)];
      mac += hex[Math.floor(Math.random() * 16)];
    }
    return mac;
  }

  percentile(arr, p) {
    if (arr.length === 0) return 0;
    const sorted = [...arr].sort((a, b) => a - b);
    const index = Math.ceil((p / 100) * sorted.length) - 1;
    return sorted[Math.min(index, sorted.length - 1)];
  }

  start() {
    this.server.listen(this.port, () => {
      logger.info(`MEC Server (${this.mecId}) started on port ${this.port}`);
      logger.info(`WebSocket available on ws://localhost:${this.port}`);
      logger.info(`Security: ${this.securityEnabled ? 'ENABLED (Zero Trust)' : 'DISABLED'}`);
      logger.info(`Network Slicing: ${this.slicingEnabled ? 'ENABLED (5G SLA)' : 'DISABLED'}`);
      logger.info(`API Documentation:`);
      logger.info(`  Core APIs:`);
      logger.info(`  GET  /health              - Health check`);
      logger.info(`  GET  /api/stats           - Combined statistics`);
      logger.info(`  GET  /api/pfcp/stats      - PFCP statistics`);
      logger.info(`  GET  /api/srv6/stats      - SRv6 statistics`);
      logger.info(`  GET  /api/tsn/stats       - TSN statistics`);
      logger.info(`  GET  /api/sensors         - Connected sensors`);
      logger.info(`  GET  /api/qos/metrics     - QoS metrics history`);
      logger.info(`  POST /api/packet/send     - Send test packet`);
      logger.info(`  POST /api/sensor/register - Register sensor`);
      logger.info(`  POST /api/session/create  - Create PFCP session`);
      logger.info(`  `);
      logger.info(`  Security APIs (Zero Trust):`);
      logger.info(`  POST /api/auth/register   - Register device`);
      logger.info(`  POST /api/auth/authenticate - Authenticate device`);
      logger.info(`  POST /api/auth/refresh    - Refresh token`);
      logger.info(`  POST /api/auth/logout     - Revoke token`);
      logger.info(`  GET  /api/auth/devices    - List devices`);
      logger.info(`  GET  /api/auth/sessions   - Active sessions`);
      logger.info(`  GET  /api/auth/stats      - Auth statistics`);
      logger.info(`  POST /api/encrypt         - Encrypt data`);
      logger.info(`  POST /api/decrypt         - Decrypt data`);
      logger.info(`  GET  /api/encryption/keys - List encryption keys`);
      logger.info(`  GET  /api/dos/stats       - DoS protection stats`);
      logger.info(`  GET  /api/dos/report      - Attack report`);
      logger.info(`  POST /api/dos/whitelist   - Add to whitelist`);
      logger.info(`  POST /api/dos/blacklist   - Add to blacklist`);
      logger.info(`  `);
      logger.info(`  Network Slicing APIs (5G SLA):`);
      logger.info(`  GET  /api/slices          - List all slices`);
      logger.info(`  GET  /api/slices/:id      - Get slice details`);
      logger.info(`  POST /api/slices          - Create slice`);
      logger.info(`  GET  /api/slices/:id/metrics - Slice metrics`);
      logger.info(`  GET  /api/slices/:id/violations - SLA violations`);
      logger.info(`  POST /api/slices/:id/devices - Add device to slice`);
      logger.info(`  GET  /api/scaling/stats   - Auto-scaling stats`);
      logger.info(`  POST /api/scaling/:id/scale-up - Force scale up`);
      logger.info(`  POST /api/scaling/:id/scale-down - Force scale down`);
      logger.info(`  GET  /api/scaling/history - Scaling history`);
      logger.info(`  GET  /api/slice-types     - Slice types & SLA`);
    });

    return this;
  }
}

if (require.main === module) {
  const mecServer = new MECServer({
    mecId: process.env.MEC_ID || 'mec-001',
    port: parseInt(process.env.PORT) || 3000
  });
  mecServer.start();
}

module.exports = MECServer;
