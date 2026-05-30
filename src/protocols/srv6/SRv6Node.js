const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

class SRv6Node extends EventEmitter {
  constructor(nodeId, options = {}) {
    super();
    this.nodeId = nodeId;
    this.locator = options.locator || '2001:db8:';
    this.sidTable = new Map();
    this.policyTable = new Map();
    this.steeringTable = new Map();
    this.stats = {
      totalPackets: 0,
      encapsulatedPackets: 0,
      decapsulatedPackets: 0,
      forwardedPackets: 0,
      processedSegments: 0,
      latency: []
    };
    this.behaviorFunctions = {
      End: this.endBehavior.bind(this),
      End_X: this.endXBehavior.bind(this),
      End_T: this.endTBehavior.bind(this),
      End_DX2: this.endDX2Behavior.bind(this),
      End_DX4: this.endDX4Behavior.bind(this),
      End_DX6: this.endDX6Behavior.bind(this),
      End_DT4: this.endDT4Behavior.bind(this),
      End_DT6: this.endDT6Behavior.bind(this),
      End_B6_Encaps: this.endB6EncapsBehavior.bind(this),
      End_B6_Decaps: this.endB6DecapsBehavior.bind(this)
    };
    this.logger = options.logger || console;
  }

  allocateSID(functionName, behavior, params = {}) {
    const sid = `${this.locator}${functionName}::${this.sidTable.size + 1}`;
    const sidEntry = {
      sid,
      functionName,
      behavior,
      params,
      createdAt: Date.now(),
      active: true
    };
    this.sidTable.set(sid, sidEntry);
    this.emit('sid:allocated', sidEntry);
    return sidEntry;
  }

  createPolicy(policyId, options = {}) {
    const policy = {
      policyId: policyId || uuidv4(),
      name: options.name || 'SRv6 Policy',
      color: options.color || 0,
      endpoints: options.endpoints || [],
      candidatePaths: options.candidatePaths || [],
      activePath: null,
      bfdEnabled: options.bfdEnabled || false,
      createdAt: Date.now(),
      state: 'ACTIVE'
    };
    this.policyTable.set(policy.policyId, policy);
    this.emit('policy:created', policy);
    return policy;
  }

  addCandidatePath(policyId, path) {
    const policy = this.policyTable.get(policyId);
    if (!policy) throw new Error(`Policy not found: ${policyId}`);
    
    const candidatePath = {
      pathId: uuidv4(),
      name: path.name || 'Candidate Path',
      sidList: path.sidList || [],
      weight: path.weight || 1,
      preference: path.preference || 100,
      metric: path.metric || 0,
      status: 'UP'
    };
    policy.candidatePaths.push(candidatePath);
    
    if (!policy.activePath || candidatePath.preference > policy.activePath.preference) {
      policy.activePath = candidatePath;
    }
    
    this.emit('policy:path-added', { policy, candidatePath });
    return candidatePath;
  }

  createSteeringPolicy(steering) {
    const steeringId = uuidv4();
    const steeringEntry = {
      steeringId,
      trafficType: steering.trafficType || 'IPv4',
      matchCriteria: steering.matchCriteria || {},
      policyId: steering.policyId,
      createdAt: Date.now()
    };
    this.steeringTable.set(steeringId, steeringEntry);
    this.emit('steering:created', steeringEntry);
    return steeringEntry;
  }

  processPacket(packet) {
    const startTime = process.hrtime.bigint();
    this.stats.totalPackets++;

    let result;
    
    if (this.isSRv6Packet(packet)) {
      result = this.processSRv6Packet(packet);
      this.stats.decapsulatedPackets++;
    } else {
      result = this.steerAndEncapsulate(packet);
      if (result) {
        this.stats.encapsulatedPackets++;
      }
    }

    const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
    this.stats.latency.push(latency);
    if (this.stats.latency.length > 10000) {
      this.stats.latency.shift();
    }

    return result;
  }

  isSRv6Packet(packet) {
    return packet.nextHeader === 43 || packet.srh !== undefined;
  }

  processSRv6Packet(packet) {
    if (!packet.srh) {
      return packet;
    }

    const srh = packet.srh;
    const activeSid = srh.segments[srh.segmentsLeft];
    const sidEntry = this.sidTable.get(activeSid);

    if (!sidEntry) {
      this.logger.warn(`Unknown SID: ${activeSid}`);
      return null;
    }

    this.stats.processedSegments++;

    const behavior = this.behaviorFunctions[sidEntry.behavior];
    if (behavior) {
      return behavior(packet, srh, sidEntry);
    }

    return packet;
  }

  steerAndEncapsulate(packet) {
    for (const [steeringId, steering] of this.steeringTable) {
      if (this.matchTraffic(packet, steering)) {
        const policy = this.policyTable.get(steering.policyId);
        if (policy && policy.activePath) {
          return this.encapsulatePacket(packet, policy.activePath.sidList);
        }
      }
    }
    return null;
  }

  matchTraffic(packet, steering) {
    const criteria = steering.matchCriteria;
    
    if (criteria.sourcePrefix && !this.matchPrefix(packet.sourceIp, criteria.sourcePrefix)) {
      return false;
    }
    if (criteria.destinationPrefix && !this.matchPrefix(packet.destinationIp, criteria.destinationPrefix)) {
      return false;
    }
    if (criteria.dscp && packet.dscp !== criteria.dscp) {
      return false;
    }
    
    return true;
  }

  matchPrefix(ip, prefix) {
    return ip.startsWith(prefix.split('/')[0]);
  }

  encapsulatePacket(packet, sidList) {
    const encapsulated = {
      ...packet,
      srh: {
        nextHeader: packet.nextHeader || 6,
        headerExtLen: (sidList.length + 1) * 2,
        routingType: 4,
        segmentsLeft: sidList.length - 1,
        lastEntry: sidList.length - 1,
        flags: 0,
        tag: 0,
        segments: [...sidList].reverse()
      },
      destinationIp: sidList[sidList.length - 1],
      encapsulated: true
    };
    this.stats.forwardedPackets++;
    this.emit('packet:encapsulated', { original: packet, encapsulated });
    return encapsulated;
  }

  endBehavior(packet, srh, sidEntry) {
    if (srh.segmentsLeft === 0) {
      delete packet.srh;
      return packet;
    }
    srh.segmentsLeft--;
    packet.destinationIp = srh.segments[srh.segmentsLeft];
    return packet;
  }

  endXBehavior(packet, srh, sidEntry) {
    const result = this.endBehavior(packet, srh, sidEntry);
    if (result && sidEntry.params.nextHop) {
      result.nextHop = sidEntry.params.nextHop;
    }
    return result;
  }

  endTBehavior(packet, srh, sidEntry) {
    const result = this.endBehavior(packet, srh, sidEntry);
    if (result && sidEntry.params.vrf) {
      result.vrf = sidEntry.params.vrf;
    }
    return result;
  }

  endDX2Behavior(packet, srh, sidEntry) {
    delete packet.srh;
    packet.egressInterface = sidEntry.params.interface;
    return packet;
  }

  endDX4Behavior(packet, srh, sidEntry) {
    delete packet.srh;
    packet.nextHop = sidEntry.params.nextHop;
    packet.type = 'IPv4';
    return packet;
  }

  endDX6Behavior(packet, srh, sidEntry) {
    delete packet.srh;
    packet.nextHop = sidEntry.params.nextHop;
    packet.type = 'IPv6';
    return packet;
  }

  endDT4Behavior(packet, srh, sidEntry) {
    delete packet.srh;
    packet.vrf = sidEntry.params.vrf;
    packet.type = 'IPv4';
    return packet;
  }

  endDT6Behavior(packet, srh, sidEntry) {
    delete packet.srh;
    packet.vrf = sidEntry.params.vrf;
    packet.type = 'IPv6';
    return packet;
  }

  endB6EncapsBehavior(packet, srh, sidEntry) {
    if (sidEntry.params.sidList) {
      return this.encapsulatePacket(packet, sidEntry.params.sidList);
    }
    return packet;
  }

  endB6DecapsBehavior(packet, srh, sidEntry) {
    delete packet.srh;
    packet.decapsulated = true;
    return packet;
  }

  getStats() {
    const latencies = this.stats.latency;
    const avgLatency = latencies.length > 0 ? latencies.reduce((a, b) => a + b, 0) / latencies.length : 0;
    const p99Latency = latencies.length > 0 ? this.percentile(latencies, 99) : 0;

    return {
      nodeId: this.nodeId,
      locator: this.locator,
      sidCount: this.sidTable.size,
      policyCount: this.policyTable.size,
      steeringCount: this.steeringTable.size,
      packets: {
        total: this.stats.totalPackets,
        encapsulated: this.stats.encapsulatedPackets,
        decapsulated: this.stats.decapsulatedPackets,
        forwarded: this.stats.forwardedPackets,
        processedSegments: this.stats.processedSegments
      },
      latency: {
        average: avgLatency.toFixed(4),
        p99: p99Latency.toFixed(4),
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

module.exports = SRv6Node;
