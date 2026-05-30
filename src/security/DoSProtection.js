const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

const PROTECTION_MODES = {
  MONITOR: 'monitor',
  DETECT: 'detect',
  MITIGATE: 'mitigate',
  BLOCK: 'block'
};

const DETECTION_METHODS = {
  RATE_LIMIT: 'rate_limit',
  CONNECTION_LIMIT: 'connection_limit',
  ANOMALY_DETECTION: 'anomaly_detection',
  SLOWLORIS: 'slowloris',
  SYN_FLOOD: 'syn_flood'
};

const THREAT_LEVELS = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4
};

class DoSProtection extends EventEmitter {
  constructor(options = {}) {
    super();
    
    this.protectionId = options.protectionId || `dos-${uuidv4().slice(0, 8)}`;
    this.mode = options.mode || PROTECTION_MODES.MITIGATE;
    this.logger = options.logger || console;
    
    this.globalRateLimit = options.globalRateLimit || 10000;
    this.perIpRateLimit = options.perIpRateLimit || 100;
    this.perDeviceRateLimit = options.perDeviceRateLimit || 50;
    this.rateLimitWindow = options.rateLimitWindow || 1000;
    this.burstLimit = options.burstLimit || 500;
    
    this.maxConnectionsPerIp = options.maxConnectionsPerIp || 50;
    this.maxTotalConnections = options.maxTotalConnections || 1000;
    
    this.anomalyThreshold = options.anomalyThreshold || 2.0;
    this.slowlorisThreshold = options.slowlorisThreshold || 30000;
    this.minRequestInterval = options.minRequestInterval || 10;
    
    this.ipRequestCounts = new Map();
    this.ipConnectionCounts = new Map();
    this.deviceRequestCounts = new Map();
    this.ipWhitelist = new Set(options.ipWhitelist || []);
    this.ipBlacklist = new Set(options.ipBlacklist || []);
    this.deviceBlacklist = new Set();
    this.whitelistedDevices = new Set(options.deviceWhitelist || []);
    
    this.activeConnections = new Map();
    this.requestHistory = [];
    this.maxHistorySize = options.maxHistorySize || 10000;
    
    this.threatIntelligence = {
      knownAttackers: new Set(),
      attackSignatures: new Map(),
      lastUpdated: Date.now()
    };
    
    this.stats = {
      totalRequests: 0,
      blockedRequests: 0,
      rateLimitedRequests: 0,
      detectedAttacks: 0,
      mitigatedAttacks: 0,
      activeConnections: 0,
      currentThreatLevel: THREAT_LEVELS.LOW
    };
    
    this._lastBlockedCount = 0;
    this._lastRateLimitedCount = 0;
    this._detectedAttackTypes = new Set();
    
    this.anomalyBaseline = null;
    this.startCleanupTimers();
    this.startBaselineCalculation();
  }

  start() {
    this.logger.info(`DoS Protection (${this.protectionId}) started in ${this.mode} mode`);
    this.emit('dos:started', { protectionId: this.protectionId, mode: this.mode });
    return this;
  }

  stop() {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = null;
    }
    if (this.baselineInterval) {
      clearInterval(this.baselineInterval);
      this.baselineInterval = null;
    }
    this.logger.info(`DoS Protection (${this.protectionId}) stopped`);
    this.emit('dos:stopped', { protectionId: this.protectionId });
    return this;
  }

  checkRequest(request) {
    this.stats.totalRequests++;
    
    const { sourceIp, deviceId, requestSize, requestTime, headers, path } = request;
    const now = Date.now();
    
    if (this.ipBlacklist.has(sourceIp)) {
      this.stats.blockedRequests++;
      this.emit('request:blocked', { sourceIp, reason: 'ip_blacklisted' });
      return { allowed: false, reason: 'ip_blacklisted' };
    }
    
    if (this.deviceBlacklist.has(deviceId)) {
      this.stats.blockedRequests++;
      this.emit('request:blocked', { deviceId, reason: 'device_blacklisted' });
      return { allowed: false, reason: 'device_blacklisted' };
    }
    
    if (this.threatIntelligence.knownAttackers.has(sourceIp)) {
      this.stats.blockedRequests++;
      this.emit('request:blocked', { sourceIp, reason: 'known_attacker' });
      return { allowed: false, reason: 'known_attacker' };
    }
    
    if (this.ipWhitelist.has(sourceIp) || this.whitelistedDevices.has(deviceId)) {
      this.recordRequest(request);
      return { allowed: true, whitelisted: true };
    }
    
    const rateLimitResult = this.checkRateLimits(request, now);
    if (!rateLimitResult.allowed) {
      return rateLimitResult;
    }
    
    const connectionResult = this.checkConnectionLimits(request, now);
    if (!connectionResult.allowed) {
      return connectionResult;
    }
    
    const anomalyResult = this.checkAnomalies(request, now);
    if (!anomalyResult.allowed) {
      return anomalyResult;
    }
    
    const slowlorisResult = this.checkSlowloris(request, now);
    if (!slowlorisResult.allowed) {
      return slowlorisResult;
    }
    
    const floodResult = this.checkFloodAttacks(request, now);
    if (!floodResult.allowed) {
      return floodResult;
    }
    
    this.recordRequest(request);
    this.updateThreatLevel();
    
    return { allowed: true };
  }

  checkRateLimits(request, now) {
    const { sourceIp, deviceId } = request;
    
    if (!this.ipRequestCounts.has(sourceIp)) {
      this.ipRequestCounts.set(sourceIp, { count: 0, windowStart: now, burstCount: 0 });
    }
    
    const ipStats = this.ipRequestCounts.get(sourceIp);
    
    if (now - ipStats.windowStart > this.rateLimitWindow) {
      ipStats.windowStart = now;
      ipStats.count = 0;
      ipStats.burstCount = 0;
    }
    
    ipStats.count++;
    ipStats.burstCount++;
    
    if (ipStats.count >= this.perIpRateLimit * 2) {
      if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
        const attackKey = sourceIp;
        if (!this._detectedAttackTypes.has(attackKey)) {
          this._detectedAttackTypes.add(attackKey);
          this.stats.detectedAttacks++;
        }
        this.stats.mitigatedAttacks++;
        this.stats.rateLimitedRequests++;
        this.stats.blockedRequests++;
        this.emit('flood:detected', { sourceIp, count: ipStats.count });
        if (this.mode === PROTECTION_MODES.BLOCK) {
          this.blacklistIp(sourceIp, 300000);
        }
        this.updateThreatLevel();
        return { 
          allowed: false, 
          reason: 'flood_attack_detected', 
          retryAfter: this.rateLimitWindow - (now - ipStats.windowStart)
        };
      }
    }
    
    if (ipStats.count > this.perIpRateLimit) {
      if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
        this.stats.rateLimitedRequests++;
        this.stats.blockedRequests++;
        this.emit('rate:limit:exceeded', { sourceIp, count: ipStats.count });
        this.updateThreatLevel();
        return { 
          allowed: false, 
          reason: 'rate_limit_exceeded', 
          retryAfter: this.rateLimitWindow - (now - ipStats.windowStart)
        };
      }
    }
    
    if (ipStats.burstCount > this.burstLimit) {
      if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
        const attackKey = sourceIp;
        if (!this._detectedAttackTypes.has(attackKey)) {
          this._detectedAttackTypes.add(attackKey);
          this.stats.detectedAttacks++;
        }
        this.stats.blockedRequests++;
        this.emit('burst:detected', { sourceIp, burstCount: ipStats.burstCount });
        this.updateThreatLevel();
        return { allowed: false, reason: 'burst_limit_exceeded' };
      }
    }
    
    if (deviceId) {
      if (!this.deviceRequestCounts.has(deviceId)) {
        this.deviceRequestCounts.set(deviceId, { count: 0, windowStart: now });
      }
      
      const deviceStats = this.deviceRequestCounts.get(deviceId);
      if (now - deviceStats.windowStart > this.rateLimitWindow) {
        deviceStats.windowStart = now;
        deviceStats.count = 0;
      }
      
      deviceStats.count++;
      
      if (deviceStats.count > this.perDeviceRateLimit) {
        if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
          this.stats.rateLimitedRequests++;
          this.stats.blockedRequests++;
          return { allowed: false, reason: 'device_rate_limit_exceeded' };
        }
      }
    }
    
    return { allowed: true };
  }

  checkConnectionLimits(request, now) {
    const { sourceIp, connectionId } = request;
    
    if (connectionId) {
      this.activeConnections.set(connectionId, {
        sourceIp,
        startTime: now,
        lastActivity: now,
        requestCount: 1
      });
      
      const ipConnections = Array.from(this.activeConnections.values())
        .filter(c => c.sourceIp === sourceIp).length;
      
      if (ipConnections > this.maxConnectionsPerIp) {
        if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
          const attackKey = sourceIp;
          if (!this._detectedAttackTypes.has(attackKey)) {
            this._detectedAttackTypes.add(attackKey);
            this.stats.detectedAttacks++;
          }
          this.stats.blockedRequests++;
          this.emit('connection:limit:exceeded', { sourceIp, connections: ipConnections });
          this.updateThreatLevel();
          return { allowed: false, reason: 'connection_limit_exceeded' };
        }
      }
      
      if (this.activeConnections.size > this.maxTotalConnections) {
        if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
          const attackKey = sourceIp;
          if (!this._detectedAttackTypes.has(attackKey)) {
            this._detectedAttackTypes.add(attackKey);
            this.stats.detectedAttacks++;
          }
          this.stats.blockedRequests++;
          this.emit('connection:limit:global', { total: this.activeConnections.size });
          this.updateThreatLevel();
          return { allowed: false, reason: 'global_connection_limit' };
        }
      }
    }
    
    this.stats.activeConnections = this.activeConnections.size;
    return { allowed: true };
  }

  checkAnomalies(request, now) {
    const { requestSize, requestTime, headers, path, sourceIp } = request;
    
    if (this.anomalyBaseline) {
      const zScoreRequestSize = Math.abs(requestSize - this.anomalyBaseline.avgRequestSize) / 
        (this.anomalyBaseline.stdRequestSize || 1);
      const zScoreRequestTime = Math.abs(requestTime - this.anomalyBaseline.avgRequestTime) / 
        (this.anomalyBaseline.stdRequestTime || 1);
      
      if (zScoreRequestSize > this.anomalyThreshold || zScoreRequestTime > this.anomalyThreshold) {
        this.emit('anomaly:detected', {
          sourceIp,
          zScoreRequestSize,
          zScoreRequestTime,
          requestSize,
          requestTime
        });
        
        if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
          const attackKey = sourceIp;
          if (!this._detectedAttackTypes.has(attackKey)) {
            this._detectedAttackTypes.add(attackKey);
            this.stats.detectedAttacks++;
          }
          this.stats.blockedRequests++;
          this.updateThreatLevel();
          return { allowed: false, reason: 'anomaly_detected' };
        }
      }
    }
    
    if (requestSize > 10000000) {
      this.stats.blockedRequests++;
      this.emit('oversized:request', { sourceIp, size: requestSize });
      this.updateThreatLevel();
      return { allowed: false, reason: 'request_too_large' };
    }
    
    return { allowed: true };
  }

  checkSlowloris(request, now) {
    const { connectionId, headers, partialRequest, requestTime, sourceIp } = request;
    
    if (requestTime && requestTime > this.slowlorisThreshold) {
      this.emit('slowloris:detected', {
        sourceIp,
        duration: requestTime
      });
      
      if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
        const attackKey = sourceIp;
        if (!this._detectedAttackTypes.has(attackKey)) {
          this._detectedAttackTypes.add(attackKey);
          this.stats.detectedAttacks++;
        }
        this.stats.blockedRequests++;
        this.updateThreatLevel();
        return { allowed: false, reason: 'slowloris_detected' };
      }
    }
    
    if (connectionId && partialRequest) {
      const connection = this.activeConnections.get(connectionId);
      if (connection) {
        if (now - connection.startTime > this.slowlorisThreshold) {
          this.emit('slowloris:detected', {
            sourceIp,
            duration: now - connection.startTime
          });
          
          if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
            const attackKey = sourceIp;
            if (!this._detectedAttackTypes.has(attackKey)) {
              this._detectedAttackTypes.add(attackKey);
              this.stats.detectedAttacks++;
            }
            this.stats.blockedRequests++;
            this.activeConnections.delete(connectionId);
            this.updateThreatLevel();
            return { allowed: false, reason: 'slowloris_detected' };
          }
        }
      }
    }
    
    return { allowed: true };
  }

  checkFloodAttacks(request, now) {
    const { sourceIp, requestTime } = request;
    
    const ipStats = this.ipRequestCounts.get(sourceIp);
    const requestCount = ipStats ? ipStats.count : 0;
    
    if (requestCount >= this.perIpRateLimit * 2) {
      this.emit('flood:detected', {
        sourceIp,
        requestCount,
        timeWindow: '1s'
      });
      
      if (this.mode === PROTECTION_MODES.MITIGATE || this.mode === PROTECTION_MODES.BLOCK) {
        const attackKey = sourceIp;
        if (!this._detectedAttackTypes.has(attackKey)) {
          this._detectedAttackTypes.add(attackKey);
          this.stats.detectedAttacks++;
        }
        this.stats.mitigatedAttacks++;
        this.stats.blockedRequests++;
        
        if (this.mode === PROTECTION_MODES.BLOCK) {
          this.blacklistIp(sourceIp, 300000);
        }
        
        this.updateThreatLevel();
        return { allowed: false, reason: 'flood_attack_detected' };
      }
    }
    
    if (requestTime < this.minRequestInterval && requestCount > 10) {
      this.stats.blockedRequests++;
      this.emit('request:spam', { sourceIp, requestTime });
      this.updateThreatLevel();
      return { allowed: false, reason: 'requests_too_frequent' };
    }
    
    return { allowed: true };
  }

  recordRequest(request) {
    const { sourceIp, requestSize, requestTime, path, deviceId } = request;
    const now = Date.now();
    
    this.requestHistory.push({
      sourceIp,
      deviceId,
      requestSize,
      requestTime,
      path,
      timestamp: now
    });
    
    if (this.requestHistory.length > this.maxHistorySize) {
      this.requestHistory.shift();
    }
    
    const connection = this.activeConnections.get(request.connectionId);
    if (connection) {
      connection.lastActivity = now;
      connection.requestCount++;
    }
  }

  updateThreatLevel() {
    const totalBlocked = this.stats.blockedRequests;
    const totalRateLimited = this.stats.rateLimitedRequests;
    
    if (totalBlocked > 100 || totalRateLimited > 500) {
      this.stats.currentThreatLevel = THREAT_LEVELS.CRITICAL;
    } else if (totalBlocked > 50 || totalRateLimited > 200) {
      this.stats.currentThreatLevel = THREAT_LEVELS.HIGH;
    } else if (totalBlocked > 10 || totalRateLimited > 50) {
      this.stats.currentThreatLevel = THREAT_LEVELS.MEDIUM;
    } else {
      this.stats.currentThreatLevel = THREAT_LEVELS.LOW;
    }
    
    this.emit('threat:level:changed', { level: this.stats.currentThreatLevel });
  }

  blacklistIp(ip, duration = 3600000) {
    this.ipBlacklist.add(ip);
    this.emit('ip:blacklisted', { ip, duration });
    
    if (duration > 0) {
      setTimeout(() => {
        this.unblacklistIp(ip);
      }, duration);
    }
    
    return true;
  }

  unblacklistIp(ip) {
    this.ipBlacklist.delete(ip);
    this.emit('ip:unblacklisted', { ip });
    return true;
  }

  whitelistIp(ip) {
    this.ipWhitelist.add(ip);
    this.emit('ip:whitelisted', { ip });
    return true;
  }

  unwhitelistIp(ip) {
    this.ipWhitelist.delete(ip);
    this.emit('ip:unwhitelisted', { ip });
    return true;
  }

  blacklistDevice(deviceId, duration = 3600000) {
    this.deviceBlacklist.add(deviceId);
    this.emit('device:blacklisted', { deviceId, duration });
    
    if (duration > 0) {
      setTimeout(() => {
        this.unblacklistDevice(deviceId);
      }, duration);
    }
    
    return true;
  }

  unblacklistDevice(deviceId) {
    this.deviceBlacklist.delete(deviceId);
    this.emit('device:unblacklisted', { deviceId });
    return true;
  }

  closeConnection(connectionId) {
    if (this.activeConnections.has(connectionId)) {
      this.activeConnections.delete(connectionId);
      this.stats.activeConnections = this.activeConnections.size;
      return true;
    }
    return false;
  }

  startBaselineCalculation() {
    setInterval(() => {
      if (this.requestHistory.length >= 100) {
        const sizes = this.requestHistory.map(r => r.requestSize);
        const times = this.requestHistory.map(r => r.requestTime);
        
        const avgSize = sizes.reduce((a, b) => a + b, 0) / sizes.length;
        const avgTime = times.reduce((a, b) => a + b, 0) / times.length;
        
        const stdSize = Math.sqrt(
          sizes.reduce((sum, size) => sum + Math.pow(size - avgSize, 2), 0) / sizes.length
        );
        const stdTime = Math.sqrt(
          times.reduce((sum, time) => sum + Math.pow(time - avgTime, 2), 0) / times.length
        );
        
        this.anomalyBaseline = {
          avgRequestSize: avgSize,
          stdRequestSize: stdSize,
          avgRequestTime: avgTime,
          stdRequestTime: stdTime,
          calculatedAt: Date.now()
        };
      }
    }, 60000);
  }

  startCleanupTimers() {
    setInterval(() => {
      const now = Date.now();
      
      for (const [connectionId, connection] of this.activeConnections) {
        if (now - connection.lastActivity > 300000) {
          this.activeConnections.delete(connectionId);
        }
      }
      
      for (const [ip, stats] of this.ipRequestCounts) {
        if (now - stats.windowStart > this.rateLimitWindow * 2) {
          this.ipRequestCounts.delete(ip);
        }
      }
      
      for (const [deviceId, stats] of this.deviceRequestCounts) {
        if (now - stats.windowStart > this.rateLimitWindow * 2) {
          this.deviceRequestCounts.delete(deviceId);
        }
      }
      
      this.stats.activeConnections = this.activeConnections.size;
    }, 60000);
  }

  getIpStats(ip) {
    const stats = this.ipRequestCounts.get(ip);
    const connections = Array.from(this.activeConnections.values())
      .filter(c => c.sourceIp === ip).length;
    
    return {
      ip,
      requestCount: stats?.count || 0,
      burstCount: stats?.burstCount || 0,
      activeConnections: connections,
      isWhitelisted: this.ipWhitelist.has(ip),
      isBlacklisted: this.ipBlacklist.has(ip)
    };
  }

  getStats() {
    return {
      ...this.stats,
      whitelistedIps: this.ipWhitelist.size,
      blacklistedIps: this.ipBlacklist.size,
      blacklistedDevices: this.deviceBlacklist.size,
      activeConnections: this.activeConnections.size,
      monitoredIps: this.ipRequestCounts.size,
      monitoredDevices: this.deviceRequestCounts.size,
      threatLevel: this.stats.currentThreatLevel,
      mode: this.mode
    };
  }

  getAttackReport() {
    const now = Date.now();
    const oneHourAgo = now - 3600000;
    const oneDayAgo = now - 86400000;
    
    const recentAttacks = [];
    
    return {
      protectionId: this.protectionId,
      reportGenerated: now,
      currentThreatLevel: this.stats.currentThreatLevel,
      threatLevel: this.stats.currentThreatLevel,
      mode: this.mode,
      attacksDetected: this.stats.detectedAttacks,
      blockedRequests: this.stats.blockedRequests,
      lastHour: {
        blockedRequests: this.stats.blockedRequests,
        rateLimited: this.stats.rateLimitedRequests,
        detectedAttacks: this.stats.detectedAttacks
      },
      topOffenders: Array.from(this.ipRequestCounts.entries())
        .sort((a, b) => b[1].count - a[1].count)
        .slice(0, 10)
        .map(([ip, stats]) => ({
          ip,
          requestCount: stats.count,
          isBlacklisted: this.ipBlacklist.has(ip)
        })),
      activeAttacks: this.stats.currentThreatLevel !== THREAT_LEVELS.LOW,
      recommendations: this.generateRecommendations()
    };
  }

  generateRecommendations() {
    const recommendations = [];
    
    if (this.stats.currentThreatLevel === THREAT_LEVELS.CRITICAL) {
      recommendations.push('Enable full blocking mode immediately');
      recommendations.push('Consider rate limiting all non-whitelisted traffic');
      recommendations.push('Notify security operations team');
    } else if (this.stats.currentThreatLevel === THREAT_LEVELS.HIGH) {
      recommendations.push('Monitor attack patterns closely');
      recommendations.push('Consider blocking top offending IPs');
      recommendations.push('Review firewall rules');
    } else if (this.stats.currentThreatLevel === THREAT_LEVELS.MEDIUM) {
      recommendations.push('Continue monitoring traffic patterns');
      recommendations.push('Review rate limit configurations');
    } else {
      recommendations.push('System operating normally');
    }
    
    return recommendations;
  }

  shutdown() {
    this.removeAllListeners();
    this.logger.info(`DoS Protection ${this.protectionId} shutdown`);
  }
}

module.exports = {
  DoSProtection,
  PROTECTION_MODES,
  DETECTION_METHODS,
  THREAT_LEVELS
};
