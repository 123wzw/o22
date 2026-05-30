const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

class PFCPNode extends EventEmitter {
  constructor(nodeId, options = {}) {
    super();
    this.nodeId = nodeId;
    this.nodeType = options.nodeType || 'UPF';
    this.sessionEstablishments = new Map();
    this.pdrRules = new Map();
    this.farRules = new Map();
    this.qerRules = new Map();
    this.urrRules = new Map();
    this.barRules = new Map();
    this.stats = {
      totalPackets: 0,
      forwardedPackets: 0,
      droppedPackets: 0,
      latency: []
    };
    this.logger = options.logger || console;
  }

  establishSession(remoteNodeId, sessionParams) {
    const sessionId = uuidv4();
    const session = {
      sessionId,
      localNodeId: this.nodeId,
      remoteNodeId,
      state: 'ESTABLISHED',
      createdAt: Date.now(),
      params: sessionParams,
      pdrs: [],
      fars: [],
      qers: [],
      urrs: [],
      bars: []
    };
    this.sessionEstablishments.set(sessionId, session);
    this.emit('session:established', session);
    this.logger.info(`PFCP Session established: ${sessionId}`);
    return session;
  }

  modifySession(sessionId, modifications) {
    const session = this.sessionEstablishments.get(sessionId);
    if (!session) throw new Error(`Session not found: ${sessionId}`);
    Object.assign(session.params, modifications);
    session.state = 'MODIFIED';
    this.emit('session:modified', session);
    return session;
  }

  deleteSession(sessionId) {
    const session = this.sessionEstablishments.get(sessionId);
    if (!session) throw new Error(`Session not found: ${sessionId}`);
    session.state = 'DELETED';
    this.sessionEstablishments.delete(sessionId);
    this.emit('session:deleted', session);
    return session;
  }

  createPDR(sessionId, pdr) {
    const session = this.sessionEstablishments.get(sessionId);
    if (!session) throw new Error(`Session not found: ${sessionId}`);
    const pdrId = uuidv4();
    const pdrRule = {
      pdrId,
      sessionId,
      precedence: pdr.precedence || 100,
      pdi: {
        sourceInterface: pdr.sourceInterface || 'ACCESS',
        networkInstance: pdr.networkInstance,
        ueIpAddress: pdr.ueIpAddress,
        fTeid: pdr.fTeid,
        sdfFilter: pdr.sdfFilter
      },
      outerHeaderRemoval: pdr.outerHeaderRemoval,
      farId: pdr.farId,
      qerIds: pdr.qerIds || [],
      urrIds: pdr.urrIds || [],
      createdAt: Date.now()
    };
    this.pdrRules.set(pdrId, pdrRule);
    session.pdrs.push(pdrId);
    this.emit('pdr:created', pdrRule);
    return pdrRule;
  }

  createFAR(sessionId, far) {
    const session = this.sessionEstablishments.get(sessionId);
    if (!session) throw new Error(`Session not found: ${sessionId}`);
    const farId = uuidv4();
    const farRule = {
      farId,
      sessionId,
      applyAction: far.applyAction || 'FORW',
      forwardingParameters: {
        destinationInterface: far.destinationInterface || 'CORE',
        networkInstance: far.networkInstance,
        outerHeaderCreation: far.outerHeaderCreation,
        transportLevelMarking: far.transportLevelMarking,
        redirectInformation: far.redirectInformation
      },
      createdAt: Date.now()
    };
    this.farRules.set(farId, farRule);
    session.fars.push(farId);
    this.emit('far:created', farRule);
    return farRule;
  }

  createQER(sessionId, qer) {
    const session = this.sessionEstablishments.get(sessionId);
    if (!session) throw new Error(`Session not found: ${sessionId}`);
    const qerId = uuidv4();
    const qerRule = {
      qerId,
      sessionId,
      qfi: qer.qfi || 9,
      rqi: qer.rqi || false,
      qosParameters: {
        mbrUL: qer.mbrUL || '1000000000',
        mbrDL: qer.mbrDL || '1000000000',
        gbrUL: qer.gbrUL,
        gbrDL: qer.gbrDL,
        maximumPacketLossRate: qer.maximumPacketLossRate || '0.001'
      },
      createdAt: Date.now()
    };
    this.qerRules.set(qerId, qerRule);
    session.qers.push(qerId);
    this.emit('qer:created', qerRule);
    return qerRule;
  }

  classifyPacket(packet) {
    const startTime = process.hrtime.bigint();
    this.stats.totalPackets++;

    for (const [pdrId, pdr] of this.pdrRules) {
      if (this.matchPDR(packet, pdr)) {
        const far = this.farRules.get(pdr.farId);
        if (far) {
          const result = this.applyFAR(packet, far, pdr);
          const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
          this.stats.latency.push(latency);
          if (this.stats.latency.length > 10000) {
            this.stats.latency.shift();
          }
          this.stats.forwardedPackets++;
          this.emit('packet:forwarded', { packet, pdr, far, latency });
          return result;
        }
      }
    }

    this.stats.droppedPackets++;
    this.emit('packet:dropped', packet);
    return null;
  }

  matchPDR(packet, pdr) {
    if (pdr.pdi.ueIpAddress && packet.sourceIp !== pdr.pdi.ueIpAddress) {
      return false;
    }
    if (pdr.pdi.sdfFilter) {
      if (pdr.pdi.sdfFilter.protocol && packet.protocol !== pdr.pdi.sdfFilter.protocol) {
        return false;
      }
      if (pdr.pdi.sdfFilter.destinationPort && packet.destinationPort !== pdr.pdi.sdfFilter.destinationPort) {
        return false;
      }
    }
    return true;
  }

  applyFAR(packet, far, pdr) {
    const result = {
      originalPacket: packet,
      forwardedPacket: { ...packet },
      action: far.applyAction,
      timestamp: Date.now()
    };

    switch (far.applyAction) {
      case 'FORW':
        result.forwardedPacket.outgoingInterface = far.forwardingParameters.destinationInterface;
        if (far.forwardingParameters.outerHeaderCreation) {
          result.forwardedPacket.outerHeader = far.forwardingParameters.outerHeaderCreation;
        }
        if (far.forwardingParameters.transportLevelMarking) {
          result.forwardedPacket.dscp = far.forwardingParameters.transportLevelMarking;
        }
        break;
      case 'DROP':
        result.action = 'DROP';
        break;
      case 'BUFF':
        result.action = 'BUFFER';
        break;
      case 'NOCP':
        result.action = 'NOTIFY';
        break;
    }

    return result;
  }

  getStats() {
    const latencies = this.stats.latency;
    const avgLatency = latencies.length > 0 ? latencies.reduce((a, b) => a + b, 0) / latencies.length : 0;
    const p99Latency = latencies.length > 0 ? this.percentile(latencies, 99) : 0;
    const p99999Latency = latencies.length > 0 ? this.percentile(latencies, 99.999) : 0;

    return {
      nodeId: this.nodeId,
      nodeType: this.nodeType,
      activeSessions: this.sessionEstablishments.size,
      pdrCount: this.pdrRules.size,
      farCount: this.farRules.size,
      qerCount: this.qerRules.size,
      packets: {
        total: this.stats.totalPackets,
        forwarded: this.stats.forwardedPackets,
        dropped: this.stats.droppedPackets,
        forwardingRate: this.stats.totalPackets > 0 
          ? (this.stats.forwardedPackets / this.stats.totalPackets * 100).toFixed(3) 
          : 0
      },
      latency: {
        average: avgLatency.toFixed(4),
        p99: p99Latency.toFixed(4),
        p99999: p99999Latency.toFixed(4),
        unit: 'ms'
      }
    };
  }

  percentile(arr, p) {
    if (arr.length === 0) return 0;
    const sorted = [...arr].sort((a, b) => a - b);
    const index = Math.ceil((p / 100) * sorted.length) - 1;
    return sorted[Math.min(index, sorted.length - 1)];
  }
}

module.exports = PFCPNode;
