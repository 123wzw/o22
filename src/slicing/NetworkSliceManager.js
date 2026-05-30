const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

const SLICE_TYPES = {
  MOTION_CONTROL: 'motion_control',
  VIDEO_SURVEILLANCE: 'video_surveillance',
  GENERAL_DATA: 'general_data',
  VOICE_COMMUNICATION: 'voice_communication',
  EMERGENCY_SERVICES: 'emergency_services',
  CUSTOM: 'custom'
};

const SLICE_STATUS = {
  ACTIVE: 'active',
  INACTIVE: 'inactive',
  SCALING_UP: 'scaling_up',
  SCALING_DOWN: 'scaling_down',
  DEGRADED: 'degraded',
  FAILED: 'failed'
};

const SLA_PARAMETERS = {
  [SLICE_TYPES.MOTION_CONTROL]: {
    maxLatency: 1,
    maxJitter: 0.1,
    minBandwidth: 10,
    maxBandwidth: 100,
    reliability: 99.9999,
    packetLossRate: 0.0001,
    priority: 1,
    qfi: 1,
    pcp: 7,
    defaultResourceAllocation: {
      cpu: 4,
      memory: 8192,
      bandwidth: 50
    }
  },
  [SLICE_TYPES.VIDEO_SURVEILLANCE]: {
    maxLatency: 50,
    maxJitter: 10,
    minBandwidth: 100,
    maxBandwidth: 1000,
    reliability: 99.99,
    packetLossRate: 0.01,
    priority: 3,
    qfi: 3,
    pcp: 5,
    defaultResourceAllocation: {
      cpu: 8,
      memory: 16384,
      bandwidth: 500
    }
  },
  [SLICE_TYPES.GENERAL_DATA]: {
    maxLatency: 100,
    maxJitter: 50,
    minBandwidth: 10,
    maxBandwidth: 100,
    reliability: 99.9,
    packetLossRate: 0.1,
    priority: 5,
    qfi: 5,
    pcp: 3,
    defaultResourceAllocation: {
      cpu: 2,
      memory: 4096,
      bandwidth: 50
    }
  },
  [SLICE_TYPES.VOICE_COMMUNICATION]: {
    maxLatency: 10,
    maxJitter: 1,
    minBandwidth: 5,
    maxBandwidth: 50,
    reliability: 99.999,
    packetLossRate: 0.001,
    priority: 2,
    qfi: 2,
    pcp: 6,
    defaultResourceAllocation: {
      cpu: 2,
      memory: 2048,
      bandwidth: 25
    }
  },
  [SLICE_TYPES.EMERGENCY_SERVICES]: {
    maxLatency: 0.5,
    maxJitter: 0.05,
    minBandwidth: 50,
    maxBandwidth: 500,
    reliability: 99.99999,
    packetLossRate: 0.00001,
    priority: 0,
    qfi: 0,
    pcp: 7,
    defaultResourceAllocation: {
      cpu: 16,
      memory: 32768,
      bandwidth: 200
    }
  }
};

class NetworkSliceManager extends EventEmitter {
  constructor(options = {}) {
    super();
    
    this.managerId = options.managerId || `slice-mgr-${uuidv4().slice(0, 8)}`;
    this.logger = options.logger || console;
    this.maxSlices = options.maxSlices || 1024;
    
    this.totalResources = options.totalResources || {
      cpu: 64,
      memory: 131072,
      bandwidth: 10000
    };
    
    this.slices = new Map();
    this.sliceFlows = new Map();
    this.performanceHistory = new Map();
    this.slaViolations = [];
    
    this.stats = {
      totalSlicesCreated: 0,
      totalSlicesDeleted: 0,
      totalSlaViolations: 0,
      totalScaleEvents: 0,
      activeSlices: 0
    };
    
    this.startMonitoring();
  }

  createDefaultSlices() {
    const defaultSlices = [
      {
        type: SLICE_TYPES.MOTION_CONTROL,
        name: 'Motion Control Slice',
        description: 'For robotics, CNC, and motion control applications'
      },
      {
        type: SLICE_TYPES.VIDEO_SURVEILLANCE,
        name: 'Video Surveillance Slice',
        description: 'For camera and video monitoring applications'
      },
      {
        type: SLICE_TYPES.GENERAL_DATA,
        name: 'General Data Slice',
        description: 'For general sensor data collection'
      },
      {
        type: SLICE_TYPES.VOICE_COMMUNICATION,
        name: 'Voice Communication Slice',
        description: 'For voice and audio communication'
      },
      {
        type: SLICE_TYPES.EMERGENCY_SERVICES,
        name: 'Emergency Services Slice',
        description: 'For emergency and safety critical services'
      }
    ];

    const createdSlices = [];
    for (const sliceConfig of defaultSlices) {
      try {
        const existing = Array.from(this.slices.values()).find(s => s.type === sliceConfig.type);
        if (!existing) {
          const result = this.createSlice(sliceConfig);
          createdSlices.push(result);
        }
      } catch (error) {
        this.logger.warn(`Failed to create default slice ${sliceConfig.type}: ${error.message}`);
      }
    }

    this.logger.info(`Created ${createdSlices.length} default slices`);
    return createdSlices;
  }

  createSlice(sliceConfig) {
    if (this.slices.size >= this.maxSlices) {
      throw new Error(`Maximum number of slices (${this.maxSlices}) reached`);
    }
    
    const sliceType = sliceConfig.type || SLICE_TYPES.GENERAL_DATA;
    const templateSla = SLA_PARAMETERS[sliceType] || SLA_PARAMETERS[SLICE_TYPES.GENERAL_DATA];
    
    const sliceId = sliceConfig.sliceId || `slice-${uuidv4().slice(0, 8)}`;
    const now = Date.now();
    
    const sla = {
      ...templateSla,
      ...sliceConfig.sla,
      maxLatency: sliceConfig.sla?.maxLatency ?? templateSla.maxLatency,
      maxJitter: sliceConfig.sla?.maxJitter ?? templateSla.maxJitter,
      minBandwidth: sliceConfig.sla?.minBandwidth ?? templateSla.minBandwidth,
      maxBandwidth: sliceConfig.sla?.maxBandwidth ?? templateSla.maxBandwidth,
      reliability: sliceConfig.sla?.reliability ?? templateSla.reliability,
      packetLossRate: sliceConfig.sla?.packetLossRate ?? templateSla.packetLossRate
    };
    
    const resourceAllocation = {
      ...templateSla.defaultResourceAllocation,
      ...sliceConfig.resourceAllocation
    };
    
    if (!this.canAllocateResources(resourceAllocation)) {
      throw new Error('Insufficient resources to create slice');
    }
    
    const slice = {
      sliceId,
      name: sliceConfig.name || `${sliceType}-${sliceId}`,
      type: sliceType,
      description: sliceConfig.description || '',
      status: SLICE_STATUS.ACTIVE,
      sla,
      resourceAllocation: {
        current: { ...resourceAllocation },
        requested: { ...resourceAllocation },
        minimum: {
          cpu: Math.max(1, resourceAllocation.cpu / 2),
          memory: Math.max(1024, resourceAllocation.memory / 2),
          bandwidth: Math.max(1, resourceAllocation.bandwidth / 2)
        },
        maximum: {
          cpu: resourceAllocation.cpu * 4,
          memory: resourceAllocation.memory * 4,
          bandwidth: resourceAllocation.bandwidth * 4
        }
      },
      devices: sliceConfig.devices || [],
      flows: new Map(),
      createdAt: now,
      lastModified: now,
      metrics: {
        latency: [],
        jitter: [],
        throughput: [],
        packetLoss: [],
        cpuUsage: [],
        memoryUsage: []
      },
      autoScaling: sliceConfig.autoScaling ?? {
        enabled: true,
        minReplicas: 1,
        maxReplicas: 10,
        targetCpuUsage: 70,
        targetMemoryUsage: 70,
        scaleUpThreshold: 80,
        scaleDownThreshold: 30,
        scaleUpDelay: 60000,
        scaleDownDelay: 300000
      },
      tags: sliceConfig.tags || [],
      metadata: sliceConfig.metadata || {}
    };
    
    this.allocateResources(resourceAllocation);
    this.slices.set(sliceId, slice);
    this.performanceHistory.set(sliceId, []);
    
    this.stats.totalSlicesCreated++;
    this.stats.activeSlices = this.slices.size;
    
    this.logger.info(`Slice created: ${sliceId} (${sliceType})`);
    this.emit('slice:created', { sliceId, slice });
    
    return {
      success: true,
      sliceId,
      slice: this.getSliceInfo(slice)
    };
  }

  deleteSlice(sliceId) {
    const slice = this.slices.get(sliceId);
    if (!slice) {
      throw new Error(`Slice not found: ${sliceId}`);
    }
    
    this.releaseResources(slice.resourceAllocation.current);
    this.slices.delete(sliceId);
    this.performanceHistory.delete(sliceId);
    
    this.stats.totalSlicesDeleted++;
    this.stats.activeSlices = this.slices.size;
    
    this.logger.info(`Slice deleted: ${sliceId}`);
    this.emit('slice:deleted', { sliceId });
    
    return true;
  }

  getSlice(sliceId) {
    const slice = this.slices.get(sliceId);
    if (!slice) return null;
    return this.getSliceInfo(slice);
  }

  getSliceInfo(slice) {
    return {
      sliceId: slice.sliceId,
      name: slice.name,
      type: slice.type,
      description: slice.description,
      status: slice.status,
      sla: slice.sla,
      resourceAllocation: {
        current: { ...slice.resourceAllocation.current },
        minimum: { ...slice.resourceAllocation.minimum },
        maximum: { ...slice.resourceAllocation.maximum }
      },
      deviceCount: slice.devices.length,
      flowCount: slice.flows.size,
      createdAt: slice.createdAt,
      lastModified: slice.lastModified,
      currentMetrics: this.getCurrentMetrics(slice),
      autoScaling: { ...slice.autoScaling },
      tags: [...slice.tags],
      metadata: { ...slice.metadata }
    };
  }

  getAllSlices() {
    return Array.from(this.slices.values()).map(slice => this.getSliceInfo(slice));
  }

  getSlicesByType(type) {
    return Array.from(this.slices.values())
      .filter(slice => slice.type === type)
      .map(slice => this.getSliceInfo(slice));
  }

  updateSliceSla(sliceId, slaUpdates) {
    const slice = this.slices.get(sliceId);
    if (!slice) {
      throw new Error(`Slice not found: ${sliceId}`);
    }
    
    slice.sla = { ...slice.sla, ...slaUpdates };
    slice.lastModified = Date.now();
    
    this.emit('slice:sla:updated', { sliceId, sla: slice.sla });
    return this.getSliceInfo(slice);
  }

  addDeviceToSlice(sliceId, deviceId) {
    const slice = this.slices.get(sliceId);
    if (!slice) {
      throw new Error(`Slice not found: ${sliceId}`);
    }
    
    if (!slice.devices.includes(deviceId)) {
      slice.devices.push(deviceId);
      slice.lastModified = Date.now();
      this.emit('slice:device:added', { sliceId, deviceId });
    }
    
    return true;
  }

  removeDeviceFromSlice(sliceId, deviceId) {
    const slice = this.slices.get(sliceId);
    if (!slice) {
      throw new Error(`Slice not found: ${sliceId}`);
    }
    
    const index = slice.devices.indexOf(deviceId);
    if (index > -1) {
      slice.devices.splice(index, 1);
      slice.lastModified = Date.now();
      this.emit('slice:device:removed', { sliceId, deviceId });
    }
    
    return true;
  }

  registerFlow(sliceId, flowInfo) {
    const slice = this.slices.get(sliceId);
    if (!slice) {
      throw new Error(`Slice not found: ${sliceId}`);
    }
    
    const flowId = flowInfo.flowId || uuidv4();
    const flow = {
      flowId,
      sourceIp: flowInfo.sourceIp,
      destinationIp: flowInfo.destinationIp,
      sourcePort: flowInfo.sourcePort,
      destinationPort: flowInfo.destinationPort,
      protocol: flowInfo.protocol || 'tcp',
      qfi: slice.sla.qfi,
      pcp: slice.sla.pcp,
      priority: slice.sla.priority,
      deviceId: flowInfo.deviceId,
      createdAt: Date.now(),
      lastSeen: Date.now(),
      bytesTransmitted: 0,
      packetsTransmitted: 0
    };
    
    slice.flows.set(flowId, flow);
    this.sliceFlows.set(flowId, sliceId);
    
    this.emit('slice:flow:registered', { sliceId, flowId, flow });
    return flowId;
  }

  updateFlowMetrics(flowId, metrics) {
    const sliceId = this.sliceFlows.get(flowId);
    if (!sliceId) return false;
    
    const slice = this.slices.get(sliceId);
    if (!slice) return false;
    
    const flow = slice.flows.get(flowId);
    if (!flow) return false;
    
    flow.lastSeen = Date.now();
    if (metrics.bytes) flow.bytesTransmitted += metrics.bytes;
    if (metrics.packets) flow.packetsTransmitted += metrics.packets;
    
    return true;
  }

  reportSliceMetrics(sliceId, metrics) {
    const slice = this.slices.get(sliceId);
    if (!slice) {
      throw new Error(`Slice not found: ${sliceId}`);
    }
    
    const now = Date.now();
    const metricPoint = { timestamp: now, ...metrics };
    
    if (metrics.latency !== undefined) slice.metrics.latency.push(metricPoint);
    if (metrics.jitter !== undefined) slice.metrics.jitter.push(metricPoint);
    if (metrics.throughput !== undefined) slice.metrics.throughput.push(metricPoint);
    if (metrics.packetLoss !== undefined) slice.metrics.packetLoss.push(metricPoint);
    if (metrics.cpuUsage !== undefined) slice.metrics.cpuUsage.push(metricPoint);
    if (metrics.memoryUsage !== undefined) slice.metrics.memoryUsage.push(metricPoint);
    
    this.trimMetrics(slice.metrics);
    
    this.checkSlaViolations(slice, metrics);
    
    const history = this.performanceHistory.get(sliceId);
    history.push(metricPoint);
    if (history.length > 1000) history.shift();
    
    this.emit('slice:metrics:updated', { sliceId, metrics });
    return true;
  }

  trimMetrics(metrics) {
    const maxPoints = 1000;
    Object.keys(metrics).forEach(key => {
      if (Array.isArray(metrics[key]) && metrics[key].length > maxPoints) {
        metrics[key] = metrics[key].slice(-maxPoints);
      }
    });
  }

  checkSlaViolations(slice, metrics) {
    const violations = [];
    
    if (metrics.latency !== undefined && metrics.latency > slice.sla.maxLatency) {
      violations.push({
        type: 'latency',
        value: metrics.latency,
        threshold: slice.sla.maxLatency,
        severity: metrics.latency > slice.sla.maxLatency * 2 ? 'critical' : 'warning'
      });
    }
    
    if (metrics.jitter !== undefined && metrics.jitter > slice.sla.maxJitter) {
      violations.push({
        type: 'jitter',
        value: metrics.jitter,
        threshold: slice.sla.maxJitter,
        severity: metrics.jitter > slice.sla.maxJitter * 2 ? 'critical' : 'warning'
      });
    }
    
    if (metrics.packetLoss !== undefined && metrics.packetLoss > slice.sla.packetLossRate) {
      violations.push({
        type: 'packetLoss',
        value: metrics.packetLoss,
        threshold: slice.sla.packetLossRate,
        severity: 'critical'
      });
    }
    
    if (metrics.throughput !== undefined && metrics.throughput < slice.sla.minBandwidth * 0.9) {
      violations.push({
        type: 'throughput',
        value: metrics.throughput,
        threshold: slice.sla.minBandwidth * 0.9,
        severity: 'warning'
      });
    }
    
    if (violations.length > 0) {
      const violationEvent = {
        sliceId: slice.sliceId,
        timestamp: Date.now(),
        violations,
        metrics
      };
      
      this.slaViolations.push(violationEvent);
      this.stats.totalSlaViolations++;
      
      if (this.slaViolations.length > 10000) {
        this.slaViolations = this.slaViolations.slice(-10000);
      }
      
      this.emit('slice:sla:violation', violationEvent);
      
      const criticalViolations = violations.filter(v => v.severity === 'critical');
      if (criticalViolations.length > 0) {
        slice.status = SLICE_STATUS.DEGRADED;
      }
    } else if (slice.status === SLICE_STATUS.DEGRADED) {
      slice.status = SLICE_STATUS.ACTIVE;
    }
    
    return violations;
  }

  getCurrentMetrics(slice) {
    const avg = arr => arr.length > 0 
      ? arr.reduce((sum, m) => sum + m[Object.keys(m).find(k => k !== 'timestamp')], 0) / arr.length
      : 0;
    
    const latest = arr => arr.length > 0 
      ? arr[arr.length - 1][Object.keys(arr[arr.length - 1]).find(k => k !== 'timestamp')]
      : 0;
    
    return {
      avgLatency: avg(slice.metrics.latency),
      avgJitter: avg(slice.metrics.jitter),
      currentThroughput: latest(slice.metrics.throughput),
      avgPacketLoss: avg(slice.metrics.packetLoss),
      avgCpuUsage: avg(slice.metrics.cpuUsage),
      avgMemoryUsage: avg(slice.metrics.memoryUsage),
      lastUpdate: slice.metrics.latency.length > 0 
        ? slice.metrics.latency[slice.metrics.latency.length - 1].timestamp
        : null
    };
  }

  canAllocateResources(required) {
    const used = this.getAllocatedResources();
    return (
      used.cpu + required.cpu <= this.totalResources.cpu &&
      used.memory + required.memory <= this.totalResources.memory &&
      used.bandwidth + required.bandwidth <= this.totalResources.bandwidth
    );
  }

  allocateResources(resources) {
    this.allocatedResources = this.getAllocatedResources();
    this.allocatedResources.cpu += resources.cpu;
    this.allocatedResources.memory += resources.memory;
    this.allocatedResources.bandwidth += resources.bandwidth;
  }

  releaseResources(resources) {
    this.allocatedResources = this.getAllocatedResources();
    this.allocatedResources.cpu = Math.max(0, this.allocatedResources.cpu - resources.cpu);
    this.allocatedResources.memory = Math.max(0, this.allocatedResources.memory - resources.memory);
    this.allocatedResources.bandwidth = Math.max(0, this.allocatedResources.bandwidth - resources.bandwidth);
  }

  getAllocatedResources() {
    if (!this.allocatedResources) {
      this.allocatedResources = { cpu: 0, memory: 0, bandwidth: 0 };
      for (const slice of this.slices.values()) {
        this.allocatedResources.cpu += slice.resourceAllocation.current.cpu;
        this.allocatedResources.memory += slice.resourceAllocation.current.memory;
        this.allocatedResources.bandwidth += slice.resourceAllocation.current.bandwidth;
      }
    }
    return this.allocatedResources;
  }

  getAvailableResources() {
    const allocated = this.getAllocatedResources();
    return {
      cpu: this.totalResources.cpu - allocated.cpu,
      memory: this.totalResources.memory - allocated.memory,
      bandwidth: this.totalResources.bandwidth - allocated.bandwidth
    };
  }

  getSlaViolations(sliceId = null, limit = 100) {
    let allViolations = [];
    for (const event of this.slaViolations) {
      if (!sliceId || event.sliceId === sliceId) {
        for (const v of event.violations) {
          allViolations.push({
            ...v,
            sliceId: event.sliceId,
            timestamp: event.timestamp
          });
        }
      }
    }
    return allViolations.slice(-limit);
  }

  getSlicePerformanceHistory(sliceId, startTime = null, endTime = null) {
    const history = this.performanceHistory.get(sliceId) || [];
    if (!startTime && !endTime) return history;
    
    return history.filter(point => {
      const afterStart = !startTime || point.timestamp >= startTime;
      const beforeEnd = !endTime || point.timestamp <= endTime;
      return afterStart && beforeEnd;
    });
  }

  startMonitoring() {
    setInterval(() => {
      for (const [sliceId, slice] of this.slices) {
        if (slice.status === SLICE_STATUS.ACTIVE || slice.status === SLICE_STATUS.DEGRADED) {
          this.emit('slice:monitor:tick', { sliceId, slice: this.getSliceInfo(slice) });
        }
      }
    }, 5000);
  }

  getStats() {
    return {
      ...this.stats,
      totalResources: { ...this.totalResources },
      allocatedResources: this.getAllocatedResources(),
      availableResources: this.getAvailableResources(),
      slicesByType: this.getSlicesByTypeStats()
    };
  }

  getSlicesByTypeStats() {
    const stats = {};
    for (const type of Object.values(SLICE_TYPES)) {
      stats[type] = Array.from(this.slices.values()).filter(s => s.type === type).length;
    }
    return stats;
  }

  shutdown() {
    this.removeAllListeners();
    this.logger.info(`Network Slice Manager ${this.managerId} shutdown`);
  }
}

module.exports = {
  NetworkSliceManager,
  SLICE_TYPES,
  SLICE_STATUS,
  SLA_PARAMETERS
};
