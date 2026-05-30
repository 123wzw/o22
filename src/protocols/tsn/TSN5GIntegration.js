const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

class TSN5GIntegration extends EventEmitter {
  constructor(options = {}) {
    super();
    this.instanceId = uuidv4();
    this.tsnBridgeId = options.tsnBridgeId || 'tsn-bridge-001';
    this.clockDomain = options.clockDomain || 'IEEE8021AS';
    this.talkerRegistry = new Map();
    this.listenerRegistry = new Map();
    this.streamRegistry = new Map();
    this.tsnQosMapping = new Map();
    this.ueContextMapping = new Map();
    this.stats = {
      totalStreams: 0,
      activeStreams: 0,
      totalPackets: 0,
      tsnPackets: 0,
      fiveGPackets: 0,
      translatedPackets: 0,
      droppedPackets: 0,
      latency: [],
      jitter: []
    };
    this.timeSensitiveScheduler = new TimeAwareScheduler();
    this.framePreemption = new FramePreemption();
    this.cqf = new CyclicQueuingAndForwarding();
    this.logger = options.logger || console;
  }

  initializeQoSMapping() {
    const mappings = [
      { pcp: 0, priority: 'BE', qfi: 9, description: 'Best Effort' },
      { pcp: 1, priority: 'BK', qfi: 8, description: 'Background' },
      { pcp: 2, priority: 'EE', qfi: 7, description: 'Excellent Effort' },
      { pcp: 3, priority: 'CA', qfi: 6, description: 'Critical Applications' },
      { pcp: 4, priority: 'VI', qfi: 5, description: 'Video' },
      { pcp: 5, priority: 'VO', qfi: 4, description: 'Voice' },
      { pcp: 6, priority: 'IC', qfi: 3, description: 'Internetwork Control' },
      { pcp: 7, priority: 'NC', qfi: 2, description: 'Network Control' }
    ];

    mappings.forEach(mapping => {
      this.tsnQosMapping.set(`pcp_${mapping.pcp}`, {
        ...mapping,
        direction: 'TSN_TO_5G'
      });
      this.tsnQosMapping.set(`qfi_${mapping.qfi}`, {
        ...mapping,
        direction: '5G_TO_TSN'
      });
    });

    this.emit('qos:mapping-initialized', this.tsnQosMapping);
    return mappings;
  }

  registerTalker(talker) {
    const talkerId = talker.talkerId || uuidv4();
    const talkerEntry = {
      talkerId,
      macAddress: talker.macAddress,
      ipAddress: talker.ipAddress,
      streamId: talker.streamId,
      dataFrameSpecification: talker.dataFrameSpecification,
      trafficSpecification: talker.trafficSpecification,
      userToNetworkRequirements: talker.userToNetworkRequirements,
      createdAt: Date.now(),
      status: 'REGISTERED'
    };
    this.talkerRegistry.set(talkerId, talkerEntry);
    this.emit('talker:registered', talkerEntry);
    return talkerEntry;
  }

  registerListener(listener) {
    const listenerId = listener.listenerId || uuidv4();
    const listenerEntry = {
      listenerId,
      macAddress: listener.macAddress,
      ipAddress: listener.ipAddress,
      streamId: listener.streamId,
      statusCode: listener.statusCode,
      createdAt: Date.now(),
      status: 'REGISTERED'
    };
    this.listenerRegistry.set(listenerId, listenerEntry);
    this.emit('listener:registered', listenerEntry);
    return listenerEntry;
  }

  establishStream(streamConfig) {
    const streamId = streamConfig.streamId || uuidv4();
    const stream = {
      streamId,
      streamType: streamConfig.streamType || 'AVB',
      talkerId: streamConfig.talkerId,
      listenerIds: streamConfig.listenerIds || [],
      vlanId: streamConfig.vlanId || 0,
      pcp: streamConfig.pcp || 0,
      qfi: streamConfig.qfi || 9,
      priority: streamConfig.priority || 'BE',
      bandwidth: streamConfig.bandwidth || 1000000,
      maxFrameSize: streamConfig.maxFrameSize || 1500,
      maxIntervalFrames: streamConfig.maxIntervalFrames || 1,
      classMeasurementInterval: streamConfig.classMeasurementInterval || 125000,
      latencyBudget: streamConfig.latencyBudget || 1000,
      jitterBudget: streamConfig.jitterBudget || 100,
      deadline: streamConfig.deadline,
      period: streamConfig.period,
      offset: streamConfig.offset || 0,
      fiveGMapping: this.mapTSNto5GQoS(streamConfig),
      createdAt: Date.now(),
      status: 'ACTIVE'
    };

    this.streamRegistry.set(streamId, stream);
    this.stats.totalStreams++;
    this.stats.activeStreams++;

    this.timeSensitiveScheduler.addStream(stream);
    this.cqf.configureStream(stream);

    this.emit('stream:established', stream);
    return stream;
  }

  mapTSNto5GQoS(tsnConfig) {
    const mapping = this.tsnQosMapping.get(`pcp_${tsnConfig.pcp}`);
    return {
      qfi: mapping ? mapping.qfi : 9,
      mbrUL: tsnConfig.bandwidth,
      mbrDL: tsnConfig.bandwidth,
      gbrUL: tsnConfig.bandwidth,
      gbrDL: tsnConfig.bandwidth,
      pdb: tsnConfig.latencyBudget,
      perc: 99.999
    };
  }

  map5GtoTSNQoS(fiveGConfig) {
    const mapping = this.tsnQosMapping.get(`qfi_${fiveGConfig.qfi}`);
    return {
      pcp: mapping ? mapping.pcp : 0,
      vlanId: fiveGConfig.vlanId || 0,
      priority: mapping ? mapping.priority : 'BE'
    };
  }

  bindUEtoTSNStream(ueId, streamId, bindingConfig) {
    const binding = {
      ueId,
      streamId,
      pduSessionId: bindingConfig.pduSessionId,
      qfi: bindingConfig.qfi,
      macAddress: bindingConfig.macAddress,
      ipAddress: bindingConfig.ipAddress,
      createdAt: Date.now(),
      status: 'BOUND'
    };

    this.ueContextMapping.set(`${ueId}_${streamId}`, binding);
    this.emit('ue:bound-to-stream', binding);
    return binding;
  }

  translateTSNto5G(frame) {
    const startTime = process.hrtime.bigint();
    this.stats.totalPackets++;
    this.stats.tsnPackets++;

    const stream = this.getStreamForFrame(frame);
    if (!stream) {
      this.stats.droppedPackets++;
      return null;
    }

    const packet = {
      packetId: uuidv4(),
      sourceMac: frame.sourceMac,
      destinationMac: frame.destinationMac,
      sourceIp: frame.sourceIp,
      destinationIp: frame.destinationIp,
      vlanId: frame.vlanId,
      pcp: frame.pcp,
      qfi: stream.fiveGMapping.qfi,
      protocol: frame.protocol,
      payload: frame.payload,
      payloadSize: frame.payloadSize,
      timestamp: Date.now(),
      sequenceNumber: frame.sequenceNumber,
      streamId: stream.streamId,
      translatedFrom: 'TSN'
    };

    const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
    this.stats.latency.push(latency);
    this.stats.translatedPackets++;

    if (this.stats.latency.length > 10000) {
      this.stats.latency.shift();
    }

    this.emit('frame:translated-tsn-to-5g', { frame, packet, latency });
    return packet;
  }

  translate5GtoTSN(packet) {
    const startTime = process.hrtime.bigint();
    this.stats.totalPackets++;
    this.stats.fiveGPackets++;

    const tsnQos = this.map5GtoTSNQoS({ qfi: packet.qfi });
    const frame = {
      frameId: uuidv4(),
      sourceMac: packet.sourceMac,
      destinationMac: packet.destinationMac,
      sourceIp: packet.sourceIp,
      destinationIp: packet.destinationIp,
      vlanId: packet.vlanId || tsnQos.vlanId,
      pcp: tsnQos.pcp,
      dei: 0,
      protocol: packet.protocol,
      payload: packet.payload,
      payloadSize: packet.payloadSize,
      timestamp: Date.now(),
      sequenceNumber: packet.sequenceNumber,
      qfi: packet.qfi,
      translatedFrom: '5G'
    };

    const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
    this.stats.latency.push(latency);
    this.stats.translatedPackets++;

    if (this.stats.latency.length > 10000) {
      this.stats.latency.shift();
    }

    this.emit('frame:translated-5g-to-tsn', { packet, frame, latency });
    return frame;
  }

  getStreamForFrame(frame) {
    for (const [streamId, stream] of this.streamRegistry) {
      if (this.matchesStream(frame, stream)) {
        return stream;
      }
    }
    return null;
  }

  matchesStream(frame, stream) {
    if (stream.vlanId && frame.vlanId !== stream.vlanId) return false;
    if (frame.pcp !== undefined && frame.pcp !== stream.pcp) return false;
    return true;
  }

  scheduleTimeSensitivePacket(packet, streamId) {
    const stream = this.streamRegistry.get(streamId);
    if (!stream) return false;

    return this.timeSensitiveScheduler.schedule(packet, stream);
  }

  getStats() {
    const latencies = this.stats.latency;
    const avgLatency = latencies.length > 0 ? latencies.reduce((a, b) => a + b, 0) / latencies.length : 0;
    const p99Latency = latencies.length > 0 ? this.percentile(latencies, 99) : 0;

    return {
      instanceId: this.instanceId,
      tsnBridgeId: this.tsnBridgeId,
      clockDomain: this.clockDomain,
      streams: {
        total: this.stats.totalStreams,
        active: this.stats.activeStreams,
        talkers: this.talkerRegistry.size,
        listeners: this.listenerRegistry.size
      },
      packets: {
        total: this.stats.totalPackets,
        tsn: this.stats.tsnPackets,
        fiveG: this.stats.fiveGPackets,
        translated: this.stats.translatedPackets,
        dropped: this.stats.droppedPackets,
        translationRate: this.stats.totalPackets > 0 
          ? (this.stats.translatedPackets / this.stats.totalPackets * 100).toFixed(3) 
          : 0
      },
      latency: {
        average: avgLatency.toFixed(4),
        p99: p99Latency.toFixed(4),
        unit: 'ms'
      },
      qosMappings: this.tsnQosMapping.size,
      ueBindings: this.ueContextMapping.size
    };
  }

  percentile(arr, p) {
    if (arr.length === 0) return 0;
    const sorted = [...arr].sort((a, b) => a - b);
    const index = Math.ceil((p / 100) * sorted.length) - 1;
    return sorted[Math.min(index, sorted.length - 1)];
  }
}

class TimeAwareScheduler {
  constructor() {
    this.scheduleTable = new Map();
    this.timeSlots = [];
    this.currentCycle = 0;
  }

  addStream(stream) {
    const slot = {
      streamId: stream.streamId,
      offset: stream.offset,
      period: stream.period,
      duration: this.calculateSlotDuration(stream),
      gateState: 'OPEN',
      priority: stream.pcp
    };
    this.timeSlots.push(slot);
    this.scheduleTable.set(stream.streamId, slot);
  }

  calculateSlotDuration(stream) {
    const bits = stream.maxFrameSize * 8;
    const bandwidth = stream.bandwidth;
    return (bits / bandwidth) * 1000000;
  }

  schedule(packet, stream) {
    const slot = this.scheduleTable.get(stream.streamId);
    if (!slot) return false;

    const now = Date.now() % slot.period;
    const nextSlotStart = Math.ceil(now / slot.period) * slot.period + slot.offset;
    
    packet.scheduledTime = nextSlotStart;
    packet.timeSlot = slot;
    
    return true;
  }

  getGateState(time) {
    const gates = [];
    for (const slot of this.timeSlots) {
      const cycleTime = time % slot.period;
      const inSlot = cycleTime >= slot.offset && cycleTime < slot.offset + slot.duration;
      gates.push({
        streamId: slot.streamId,
        gate: inSlot ? 'OPEN' : 'CLOSED'
      });
    }
    return gates;
  }
}

class FramePreemption {
  constructor() {
    this.enabled = true;
    this.expressFrames = new Set();
    this.preemptableFrames = new Set();
  }

  enable() {
    this.enabled = true;
  }

  disable() {
    this.enabled = false;
  }

  setExpressPriority(priorities) {
    this.expressFrames = new Set(priorities);
  }

  setPreemptablePriority(priorities) {
    this.preemptableFrames = new Set(priorities);
  }

  isExpress(priority) {
    return this.expressFrames.has(priority);
  }

  isPreemptable(priority) {
    return this.preemptableFrames.has(priority);
  }

  preemptFrame(expressFrame, preemptableFrame) {
    if (!this.enabled) return preemptableFrame;
    
    const remainingFragment = {
      ...preemptableFrame,
      fragmented: true,
      fragmentOffset: preemptableFrame.payloadSize - Math.floor(preemptableFrame.payloadSize / 2),
      fragmentSize: Math.floor(preemptableFrame.payloadSize / 2),
      mPacket: true
    };
    
    return remainingFragment;
  }
}

class CyclicQueuingAndForwarding {
  constructor() {
    this.queues = new Map();
    this.cycleTime = 1000;
  }

  configureStream(stream) {
    if (!this.queues.has(stream.streamId)) {
      this.queues.set(stream.streamId, {
        forward: [],
        return: [],
        maxSize: 1000
      });
    }
  }

  enqueue(packet, direction, streamId) {
    const queue = this.queues.get(streamId);
    if (!queue) return false;

    const targetQueue = direction === 'FORWARD' ? queue.forward : queue.return;
    
    if (targetQueue.length >= queue.maxSize) {
      return false;
    }

    targetQueue.push(packet);
    return true;
  }

  dequeue(direction, streamId) {
    const queue = this.queues.get(streamId);
    if (!queue) return null;

    const targetQueue = direction === 'FORWARD' ? queue.forward : queue.return;
    return targetQueue.shift();
  }

  getQueueDepth(streamId) {
    const queue = this.queues.get(streamId);
    if (!queue) return { forward: 0, return: 0 };
    return {
      forward: queue.forward.length,
      return: queue.return.length
    };
  }
}

module.exports = TSN5GIntegration;
