const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

const SCALING_POLICIES = {
  CPU_BASED: 'cpu_based',
  MEMORY_BASED: 'memory_based',
  LATENCY_BASED: 'latency_based',
  THROUGHPUT_BASED: 'throughput_based',
  PREDICTIVE: 'predictive',
  HYBRID: 'hybrid'
};

const SCALING_ACTIONS = {
  SCALE_UP: 'scale_up',
  SCALE_DOWN: 'scale_down',
  NO_CHANGE: 'no_change',
  EMERGENCY_SCALE: 'emergency_scale'
};

const SCALING_STATUS = {
  IDLE: 'idle',
  SCALING_UP: 'scaling_up',
  SCALING_DOWN: 'scaling_down',
  COOLDOWN: 'cooldown',
  ERROR: 'error'
};

class SliceAutoScaler extends EventEmitter {
  constructor(options = {}) {
    super();
    
    this.scalerId = options.scalerId || `scaler-${uuidv4().slice(0, 8)}`;
    this.logger = options.logger || console;
    this.sliceManager = options.sliceManager;
    
    this.globalScalingConfig = {
      enabled: options.globalScalingEnabled ?? true,
      defaultPolicy: options.defaultPolicy || SCALING_POLICIES.HYBRID,
      minReplicas: options.minReplicas ?? 1,
      maxReplicas: options.maxReplicas ?? 16,
      cooldownPeriod: options.cooldownPeriod || 300000,
      scaleUpDelay: options.scaleUpDelay || 60000,
      scaleDownDelay: options.scaleDownDelay || 300000,
      targetCpuUsage: options.targetCpuUsage || 70,
      targetMemoryUsage: options.targetMemoryUsage || 70,
      scaleUpThreshold: options.scaleUpThreshold || 80,
      scaleDownThreshold: options.scaleDownThreshold || 30,
      latencyThreshold: options.latencyThreshold || 0.8,
      predictiveLookAhead: options.predictiveLookAhead || 300000,
      maxScaleUpStep: options.maxScaleUpStep || 2,
      maxScaleDownStep: options.maxScaleDownStep || 1,
      emergencyScaleThreshold: options.emergencyScaleThreshold || 95,
      resourceSafetyMargin: options.resourceSafetyMargin || 10
    };
    
    this.sliceScalingConfigs = new Map();
    this.scalingStatus = new Map();
    this.scalingHistory = [];
    this.predictionModels = new Map();
    
    this.stats = {
      totalScaleUpEvents: 0,
      totalScaleDownEvents: 0,
      totalEmergencyScales: 0,
      totalScalingAttempts: 0,
      successfulScalingEvents: 0,
      failedScalingEvents: 0,
      activeScalingOperations: 0
    };
    
    this.startScalingMonitor();
  }

  start() {
    this.logger.info(`Slice Auto-Scaler (${this.scalerId}) started`);
    this.emit('scaler:started', { scalerId: this.scalerId });
    return this;
  }

  stop() {
    if (this.monitorInterval) {
      clearInterval(this.monitorInterval);
      this.monitorInterval = null;
    }
    this.logger.info(`Slice Auto-Scaler (${this.scalerId}) stopped`);
    this.emit('scaler:stopped', { scalerId: this.scalerId });
    return this;
  }

  configureSliceScaling(sliceId, config) {
    const slice = this.sliceManager?.getSlice(sliceId);
    if (!slice) {
      throw new Error(`Slice not found: ${sliceId}`);
    }
    
    const defaultConfig = {
      ...this.globalScalingConfig,
      ...slice.autoScaling,
      ...config,
      policy: config.policy || this.globalScalingConfig.defaultPolicy,
      lastScaleTime: 0,
      lastScaleAction: SCALING_ACTIONS.NO_CHANGE,
      consecutiveScaleUps: 0,
      consecutiveScaleDowns: 0
    };
    
    this.sliceScalingConfigs.set(sliceId, defaultConfig);
    this.scalingStatus.set(sliceId, {
      status: SCALING_STATUS.IDLE,
      currentReplicas: 1,
      targetReplicas: 1,
      lastScalingTime: 0,
      inCooldown: false
    });
    
    this.emit('scaling:configured', { sliceId, config: defaultConfig });
    return defaultConfig;
  }

  getSliceScalingConfig(sliceId) {
    return this.sliceScalingConfigs.get(sliceId) || null;
  }

  updateGlobalConfig(config) {
    this.globalScalingConfig = { ...this.globalScalingConfig, ...config };
    this.emit('scaling:global:updated', { config: this.globalScalingConfig });
    return this.globalScalingConfig;
  }

  evaluateScaling(sliceId, currentMetrics) {
    const config = this.sliceScalingConfigs.get(sliceId);
    if (!config || !config.enabled) {
      return { action: SCALING_ACTIONS.NO_CHANGE, reason: 'scaling_disabled' };
    }
    
    const status = this.scalingStatus.get(sliceId);
    if (!status) {
      this.configureSliceScaling(sliceId, {});
      return this.evaluateScaling(sliceId, currentMetrics);
    }
    
    const now = Date.now();
    
    if (status.inCooldown && now - status.lastScalingTime < config.cooldownPeriod) {
      return { action: SCALING_ACTIONS.NO_CHANGE, reason: 'in_cooldown' };
    }
    
    if (status.status === SCALING_STATUS.SCALING_UP || status.status === SCALING_STATUS.SCALING_DOWN) {
      return { action: SCALING_ACTIONS.NO_CHANGE, reason: 'scaling_in_progress' };
    }
    
    const slice = this.sliceManager?.getSlice(sliceId);
    if (!slice) {
      return { action: SCALING_ACTIONS.NO_CHANGE, reason: 'slice_not_found' };
    }
    
    const decision = this.makeScalingDecision(sliceId, config, status, currentMetrics, slice);
    
    if (decision.action !== SCALING_ACTIONS.NO_CHANGE) {
      return this.executeScaling(sliceId, decision, config, status, slice);
    }
    
    return decision;
  }

  makeScalingDecision(sliceId, config, status, metrics, slice) {
    const {
      cpuUsage = 0,
      memoryUsage = 0,
      latency = 0,
      throughput = 0,
      packetLoss = 0,
      activeConnections = 0
    } = metrics;
    
    const decisions = [];
    const reasons = [];
    const factors = [];
    
    const maxLatency = slice.sla?.maxLatency || 100;
    const latencyPercent = (latency / maxLatency) * 100;
    
    if (cpuUsage >= config.emergencyScaleThreshold || memoryUsage >= config.emergencyScaleThreshold || latencyPercent >= 90) {
      decisions.push(SCALING_ACTIONS.EMERGENCY_SCALE);
      if (cpuUsage >= config.emergencyScaleThreshold) {
        reasons.push(`Emergency: CPU usage ${cpuUsage.toFixed(1)}% exceeds ${config.emergencyScaleThreshold}%`);
        factors.push('cpu');
      }
      if (memoryUsage >= config.emergencyScaleThreshold) {
        reasons.push(`Emergency: Memory usage ${memoryUsage.toFixed(1)}% exceeds ${config.emergencyScaleThreshold}%`);
        factors.push('memory');
      }
      if (latencyPercent >= 90) {
        reasons.push(`Emergency: Latency ${latency.toFixed(2)}ms is ${latencyPercent.toFixed(1)}% of SLA limit`);
        factors.push('latency');
      }
    } else {
      if (config.policy === SCALING_POLICIES.CPU_BASED || config.policy === SCALING_POLICIES.HYBRID) {
        if (cpuUsage > config.scaleUpThreshold) {
          decisions.push(SCALING_ACTIONS.SCALE_UP);
          reasons.push(`CPU usage ${cpuUsage.toFixed(1)}% exceeds ${config.scaleUpThreshold}%`);
          factors.push('cpu');
        } else if (cpuUsage < config.scaleDownThreshold) {
          decisions.push(SCALING_ACTIONS.SCALE_DOWN);
          reasons.push(`CPU usage ${cpuUsage.toFixed(1)}% below ${config.scaleDownThreshold}%`);
          factors.push('cpu');
        }
      }
      
      if (config.policy === SCALING_POLICIES.MEMORY_BASED || config.policy === SCALING_POLICIES.HYBRID) {
        if (memoryUsage > config.scaleUpThreshold) {
          decisions.push(SCALING_ACTIONS.SCALE_UP);
          reasons.push(`Memory usage ${memoryUsage.toFixed(1)}% exceeds ${config.scaleUpThreshold}%`);
          factors.push('memory');
        } else if (memoryUsage < config.scaleDownThreshold) {
          decisions.push(SCALING_ACTIONS.SCALE_DOWN);
          reasons.push(`Memory usage ${memoryUsage.toFixed(1)}% below ${config.scaleDownThreshold}%`);
          factors.push('memory');
        }
      }
      
      if (config.policy === SCALING_POLICIES.LATENCY_BASED || config.policy === SCALING_POLICIES.HYBRID) {
        if (latencyPercent > config.latencyThreshold * 100) {
          decisions.push(SCALING_ACTIONS.SCALE_UP);
          reasons.push(`Latency ${latency.toFixed(2)}ms is ${latencyPercent.toFixed(1)}% of SLA limit`);
          factors.push('latency');
        }
      }
      
      if (config.policy === SCALING_POLICIES.THROUGHPUT_BASED || config.policy === SCALING_POLICIES.HYBRID) {
        const maxBandwidth = slice.sla?.maxBandwidth || 1000;
        const throughputPercent = (throughput / maxBandwidth) * 100;
        
        if (throughputPercent > 85) {
          decisions.push(SCALING_ACTIONS.SCALE_UP);
          reasons.push(`Throughput ${throughput.toFixed(1)} Mbps is ${throughputPercent.toFixed(1)}% of capacity`);
          factors.push('throughput');
        }
      }
      
      if (config.policy === SCALING_POLICIES.PREDICTIVE || config.policy === SCALING_POLICIES.HYBRID) {
        const prediction = this.predictFutureLoad(sliceId, metrics);
        if (prediction.needsScaleUp) {
          decisions.push(SCALING_ACTIONS.SCALE_UP);
          reasons.push(`Predictive: Expected load increase to ${prediction.predictedCpu.toFixed(1)}% in ${config.predictiveLookAhead / 1000}s`);
          factors.push('predictive');
        }
      }
    }
    
    if (decisions.includes(SCALING_ACTIONS.EMERGENCY_SCALE)) {
      return {
        action: SCALING_ACTIONS.EMERGENCY_SCALE,
        reason: reasons.find(r => r.includes('Emergency')),
        allReasons: reasons,
        factors
      };
    }
    
    if (decisions.includes(SCALING_ACTIONS.SCALE_UP) && !decisions.includes(SCALING_ACTIONS.SCALE_DOWN)) {
      return {
        action: SCALING_ACTIONS.SCALE_UP,
        reason: reasons.find(r => r.includes('exceeds') || r.includes('Predictive')),
        allReasons: reasons,
        factors
      };
    }
    
    if (decisions.includes(SCALING_ACTIONS.SCALE_DOWN) && !decisions.includes(SCALING_ACTIONS.SCALE_UP)) {
      return {
        action: SCALING_ACTIONS.SCALE_DOWN,
        reason: reasons.find(r => r.includes('below')),
        allReasons: reasons,
        factors
      };
    }
    
    return {
      action: SCALING_ACTIONS.NO_CHANGE,
      reason: 'Metrics within thresholds',
      allReasons: reasons,
      factors
    };
  }

  executeScaling(sliceId, decision, config, status, slice) {
    const now = Date.now();
    
    if (decision.action === SCALING_ACTIONS.SCALE_UP || decision.action === SCALING_ACTIONS.EMERGENCY_SCALE) {
      if (now - config.lastScaleTime < config.scaleUpDelay && decision.action !== SCALING_ACTIONS.EMERGENCY_SCALE) {
        return { action: SCALING_ACTIONS.NO_CHANGE, reason: 'scale_up_delay', factors: decision.factors };
      }
      
      let scaleAmount = decision.action === SCALING_ACTIONS.EMERGENCY_SCALE 
        ? Math.ceil(status.currentReplicas * 0.5) 
        : 1;
      scaleAmount = Math.min(scaleAmount, config.maxScaleUpStep);
      
      const newReplicas = Math.min(
        status.currentReplicas + scaleAmount,
        config.maxReplicas
      );
      
      if (newReplicas > status.currentReplicas) {
        return this.performScaleUp(sliceId, newReplicas, config, status, decision);
      }
      
      return { action: SCALING_ACTIONS.NO_CHANGE, reason: 'already_at_max_replicas', factors: decision.factors };
    }
    
    if (decision.action === SCALING_ACTIONS.SCALE_DOWN) {
      if (now - config.lastScaleTime < config.scaleDownDelay) {
        return { action: SCALING_ACTIONS.NO_CHANGE, reason: 'scale_down_delay', factors: decision.factors };
      }
      
      const scaleAmount = Math.min(1, config.maxScaleDownStep);
      const newReplicas = Math.max(
        status.currentReplicas - scaleAmount,
        config.minReplicas
      );
      
      if (newReplicas < status.currentReplicas) {
        return this.performScaleDown(sliceId, newReplicas, config, status, decision);
      }
      
      return { 
        action: SCALING_ACTIONS.SCALE_DOWN, 
        reason: 'already_at_min_replicas', 
        factors: decision.factors,
        alreadyAtMin: true,
        from: status.currentReplicas,
        to: status.currentReplicas,
        success: true
      };
    }
    
    return decision;
  }

  performScaleUp(sliceId, targetReplicas, config, status, decision) {
    const now = Date.now();
    const currentReplicas = status.currentReplicas;
    const scaleAmount = targetReplicas - currentReplicas;
    const originalAction = decision.action || SCALING_ACTIONS.SCALE_UP;
    
    this.stats.totalScalingAttempts++;
    this.stats.activeScalingOperations++;
    
    if (originalAction === SCALING_ACTIONS.EMERGENCY_SCALE) {
      this.stats.totalEmergencyScales++;
    }
    
    status.status = SCALING_STATUS.SCALING_UP;
    status.targetReplicas = targetReplicas;
    
    this.emit('scaling:up:start', {
      sliceId,
      from: status.currentReplicas,
      to: targetReplicas,
      reason: decision.reason,
      emergency: originalAction === SCALING_ACTIONS.EMERGENCY_SCALE
    });
    
    const availableResources = this.sliceManager?.getAvailableResources() || { cpu: 100, memory: 100000, bandwidth: 10000 };
    const fullSlice = this.sliceManager?.slices.get(sliceId);
    const slice = fullSlice || this.sliceManager?.getSlice(sliceId);
    const currentAllocation = slice?.resourceAllocation?.current || { cpu: 4, memory: 8192, bandwidth: 50 };
    
    const scaleFactor = targetReplicas / status.currentReplicas;
    const newAllocation = {
      cpu: Math.min(
        currentAllocation.cpu * scaleFactor,
        currentAllocation.cpu + (availableResources.cpu * 0.8),
        slice.resourceAllocation.maximum.cpu
      ),
      memory: Math.min(
        currentAllocation.memory * scaleFactor,
        currentAllocation.memory + (availableResources.memory * 0.8),
        slice.resourceAllocation.maximum.memory
      ),
      bandwidth: Math.min(
        currentAllocation.bandwidth * scaleFactor,
        currentAllocation.bandwidth + (availableResources.bandwidth * 0.8),
        slice.resourceAllocation.maximum.bandwidth
      )
    };
    
    try {
      if (this.sliceManager) {
        const fullSlice = this.sliceManager.slices.get(sliceId);
        if (fullSlice) {
          const additionalResources = {
            cpu: newAllocation.cpu - currentAllocation.cpu,
            memory: newAllocation.memory - currentAllocation.memory,
            bandwidth: newAllocation.bandwidth - currentAllocation.bandwidth
          };
          
          if (this.sliceManager.canAllocateResources(additionalResources)) {
            this.sliceManager.releaseResources(currentAllocation);
            this.sliceManager.allocateResources(newAllocation);
            fullSlice.resourceAllocation.current = { ...newAllocation };
            fullSlice.lastModified = now;
          }
        }
      }
      
      status.currentReplicas = targetReplicas;
      status.lastScalingTime = now;
      status.inCooldown = true;
      status.status = SCALING_STATUS.IDLE;
      
      config.lastScaleTime = now;
      config.lastScaleAction = originalAction;
      config.consecutiveScaleUps++;
      config.consecutiveScaleDowns = 0;
      
      this.stats.totalScaleUpEvents++;
      this.stats.successfulScalingEvents++;
      this.stats.activeScalingOperations--;
      
      this.recordScalingHistory(sliceId, originalAction, {
        from: currentReplicas,
        to: targetReplicas,
        reason: decision.reason,
        emergency: originalAction === SCALING_ACTIONS.EMERGENCY_SCALE,
        newAllocation
      });
      
      setTimeout(() => {
        status.inCooldown = false;
        this.emit('scaling:cooldown:end', { sliceId });
      }, config.cooldownPeriod);
      
      this.emit('scaling:up:complete', {
        sliceId,
        replicas: targetReplicas,
        allocation: newAllocation
      });
      
      return {
        action: originalAction,
        success: true,
        from: currentReplicas,
        to: targetReplicas,
        newAllocation,
        factors: decision.factors
      };
    } catch (error) {
      this.stats.failedScalingEvents++;
      this.stats.activeScalingOperations--;
      status.status = SCALING_STATUS.ERROR;
      
      this.emit('scaling:up:failed', { sliceId, error: error.message });
      
      return {
        action: originalAction,
        success: false,
        error: error.message,
        factors: decision.factors
      };
    }
  }

  performScaleDown(sliceId, targetReplicas, config, status, decision) {
    const now = Date.now();
    const currentReplicas = status.currentReplicas;
    const scaleAmount = currentReplicas - targetReplicas;
    
    this.stats.totalScalingAttempts++;
    this.stats.activeScalingOperations++;
    
    status.status = SCALING_STATUS.SCALING_DOWN;
    status.targetReplicas = targetReplicas;
    
    this.emit('scaling:down:start', {
      sliceId,
      from: currentReplicas,
      to: targetReplicas,
      reason: decision.reason
    });
    
    const fullSlice = this.sliceManager?.slices.get(sliceId);
    const slice = fullSlice || this.sliceManager?.getSlice(sliceId);
    const currentAllocation = slice?.resourceAllocation?.current || { cpu: 4, memory: 8192, bandwidth: 50 };
    const scaleFactor = targetReplicas / status.currentReplicas;
    const newAllocation = {
      cpu: Math.max(
        currentAllocation.cpu * scaleFactor,
        slice.resourceAllocation.minimum.cpu
      ),
      memory: Math.max(
        currentAllocation.memory * scaleFactor,
        slice.resourceAllocation.minimum.memory
      ),
      bandwidth: Math.max(
        currentAllocation.bandwidth * scaleFactor,
        slice.resourceAllocation.minimum.bandwidth
      )
    };
    
    try {
      if (this.sliceManager) {
        const fullSlice = this.sliceManager.slices.get(sliceId);
        if (fullSlice) {
          this.sliceManager.releaseResources(currentAllocation);
          this.sliceManager.allocateResources(newAllocation);
          fullSlice.resourceAllocation.current = { ...newAllocation };
          fullSlice.lastModified = now;
        }
      }
      
      status.currentReplicas = targetReplicas;
      status.lastScalingTime = now;
      status.inCooldown = true;
      status.status = SCALING_STATUS.IDLE;
      
      config.lastScaleTime = now;
      config.lastScaleAction = SCALING_ACTIONS.SCALE_DOWN;
      config.consecutiveScaleDowns++;
      config.consecutiveScaleUps = 0;
      
      this.stats.totalScaleDownEvents++;
      this.stats.successfulScalingEvents++;
      this.stats.activeScalingOperations--;
      
      this.recordScalingHistory(sliceId, SCALING_ACTIONS.SCALE_DOWN, {
        from: currentReplicas,
        to: targetReplicas,
        reason: decision.reason,
        newAllocation
      });
      
      setTimeout(() => {
        status.inCooldown = false;
        this.emit('scaling:cooldown:end', { sliceId });
      }, config.cooldownPeriod);
      
      this.emit('scaling:down:complete', {
        sliceId,
        replicas: targetReplicas,
        allocation: newAllocation
      });
      
      return {
        action: SCALING_ACTIONS.SCALE_DOWN,
        success: true,
        from: currentReplicas,
        to: targetReplicas,
        newAllocation,
        factors: decision.factors
      };
    } catch (error) {
      this.stats.failedScalingEvents++;
      this.stats.activeScalingOperations--;
      status.status = SCALING_STATUS.ERROR;
      
      this.emit('scaling:down:failed', { sliceId, error: error.message });
      
      return {
        action: SCALING_ACTIONS.SCALE_DOWN,
        success: false,
        error: error.message,
        factors: decision.factors
      };
    }
  }

  predictFutureLoad(sliceId, currentMetrics) {
    const history = this.sliceManager?.getSlicePerformanceHistory(sliceId) || [];
    
    if (history.length < 10) {
      return { needsScaleUp: false, predictedCpu: currentMetrics.cpuUsage || 0 };
    }
    
    const recentCpu = history.slice(-10).map(h => h.cpuUsage || 0);
    const avgCpu = recentCpu.reduce((a, b) => a + b, 0) / recentCpu.length;
    const trend = recentCpu.length > 1 
      ? recentCpu[recentCpu.length - 1] - recentCpu[0]
      : 0;
    
    const predictedCpu = Math.max(0, Math.min(100, avgCpu + trend * 2));
    
    const model = this.predictionModels.get(sliceId) || {
      alpha: 0.3,
      lastPrediction: avgCpu
    };
    
    const smoothedPrediction = model.alpha * (currentMetrics.cpuUsage || 0) + 
      (1 - model.alpha) * model.lastPrediction;
    
    model.lastPrediction = smoothedPrediction;
    this.predictionModels.set(sliceId, model);
    
    return {
      needsScaleUp: smoothedPrediction > this.globalScalingConfig.scaleUpThreshold,
      predictedCpu: smoothedPrediction,
      predictedCpuUsage: smoothedPrediction,
      predictedMemoryUsage: (currentMetrics.memoryUsage || 0) + (trend * 0.5),
      trend: trend,
      confidence: Math.min(100, history.length * 10)
    };
  }

  recordScalingHistory(sliceId, action, details) {
    const record = {
      eventId: uuidv4(),
      sliceId,
      action,
      timestamp: Date.now(),
      ...details
    };
    
    this.scalingHistory.push(record);
    
    if (this.scalingHistory.length > 10000) {
      this.scalingHistory = this.scalingHistory.slice(-10000);
    }
    
    this.emit('scaling:history:recorded', record);
    return record;
  }

  startScalingMonitor() {
    setInterval(() => {
      if (!this.sliceManager) return;
      
      const slices = this.sliceManager.getAllSlices();
      
      for (const slice of slices) {
        const config = this.sliceScalingConfigs.get(slice.sliceId);
        if (!config || !config.enabled) continue;
        
        const metrics = slice.currentMetrics;
        if (metrics.avgCpuUsage > 0 || metrics.avgLatency > 0) {
          this.evaluateScaling(slice.sliceId, {
            cpuUsage: metrics.avgCpuUsage,
            memoryUsage: metrics.avgMemoryUsage,
            latency: metrics.avgLatency,
            throughput: metrics.currentThroughput,
            packetLoss: metrics.avgPacketLoss
          });
        }
      }
    }, 10000);
  }

  forceScaleUp(sliceId, amount = 1) {
    const config = this.sliceScalingConfigs.get(sliceId);
    const status = this.scalingStatus.get(sliceId);
    const slice = this.sliceManager?.getSlice(sliceId);
    
    if (!config || !status || !slice) {
      throw new Error(`Slice or scaling config not found: ${sliceId}`);
    }
    
    const targetReplicas = Math.min(
      status.currentReplicas + amount,
      config.maxReplicas
    );
    
    return this.performScaleUp(sliceId, targetReplicas, config, status, {
      action: SCALING_ACTIONS.SCALE_UP,
      reason: 'manual_force_scale'
    });
  }

  forceScaleDown(sliceId, amount = 1) {
    const config = this.sliceScalingConfigs.get(sliceId);
    const status = this.scalingStatus.get(sliceId);
    const slice = this.sliceManager?.getSlice(sliceId);
    
    if (!config || !status || !slice) {
      throw new Error(`Slice or scaling config not found: ${sliceId}`);
    }
    
    const targetReplicas = Math.max(
      status.currentReplicas - amount,
      config.minReplicas
    );
    
    return this.performScaleDown(sliceId, targetReplicas, config, status, {
      action: SCALING_ACTIONS.SCALE_DOWN,
      reason: 'manual_force_scale'
    });
  }

  getScalingStatus(sliceId) {
    return this.scalingStatus.get(sliceId) || null;
  }

  getScalingHistory(sliceId = null, limit = 100) {
    let history = this.scalingHistory;
    if (sliceId) {
      history = history.filter(h => h.sliceId === sliceId);
    }
    return history.slice(-limit);
  }

  getScalingRecommendations() {
    const recommendations = [];
    
    for (const [sliceId, config] of this.sliceScalingConfigs) {
      const slice = this.sliceManager?.getSlice(sliceId);
      if (!slice) continue;
      
      const metrics = slice.currentMetrics;
      const status = this.scalingStatus.get(sliceId);
      
      if (metrics.avgCpuUsage > 90) {
        recommendations.push({
          sliceId,
          sliceName: slice.name,
          type: 'urgent',
          recommendation: 'Scale up immediately',
          details: `CPU usage at ${metrics.avgCpuUsage.toFixed(1)}%`
        });
      } else if (metrics.avgCpuUsage > 75) {
        recommendations.push({
          sliceId,
          sliceName: slice.name,
          type: 'warning',
          recommendation: 'Consider scaling up',
          details: `CPU usage at ${metrics.avgCpuUsage.toFixed(1)}%`
        });
      } else if (metrics.avgCpuUsage < 20 && status?.currentReplicas > 1) {
        recommendations.push({
          sliceId,
          sliceName: slice.name,
          type: 'info',
          recommendation: 'Consider scaling down',
          details: `CPU usage at ${metrics.avgCpuUsage.toFixed(1)}%`
        });
      }
    }
    
    return recommendations;
  }

  getStats() {
    return {
      ...this.stats,
      configuredSlices: this.sliceScalingConfigs.size,
      scalingEfficiency: this.stats.totalScalingAttempts > 0
        ? (this.stats.successfulScalingEvents / this.stats.totalScalingAttempts * 100).toFixed(1) + '%'
        : 'N/A',
      globalConfig: { ...this.globalScalingConfig }
    };
  }

  shutdown() {
    this.removeAllListeners();
    this.logger.info(`Slice Auto Scaler ${this.scalerId} shutdown`);
  }
}

module.exports = {
  SliceAutoScaler,
  SCALING_POLICIES,
  SCALING_ACTIONS,
  SCALING_STATUS
};
