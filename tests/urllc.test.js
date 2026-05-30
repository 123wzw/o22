const PFCPNode = require('../src/protocols/pfcp/PFCPNode');
const SRv6Node = require('../src/protocols/srv6/SRv6Node');
const TSN5GIntegration = require('../src/protocols/tsn/TSN5GIntegration');

describe('URLLC Compliance Tests', () => {
  let pfcpNode, srv6Node, tsnIntegration;

  beforeEach(() => {
    pfcpNode = new PFCPNode('test-upf');
    srv6Node = new SRv6Node('test-srv6');
    tsnIntegration = new TSN5GIntegration();
    tsnIntegration.initializeQoSMapping();
  });

  describe('PFCP Latency Tests', () => {
    test('packet classification latency should be < 1ms', () => {
      const session = pfcpNode.establishSession('smf-test', {});
      const pdr = pfcpNode.createPDR(session.sessionId, {
        ueIpAddress: '10.0.0.1'
      });
      const far = pfcpNode.createFAR(session.sessionId, {
        applyAction: 'FORW'
      });
      pdr.farId = far.farId;

      const latencies = [];
      for (let i = 0; i < 1000; i++) {
        const startTime = process.hrtime.bigint();
        pfcpNode.classifyPacket({
          sourceIp: '10.0.0.1',
          protocol: 17,
          destinationPort: 5000
        });
        const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
        latencies.push(latency);
      }

      const avgLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
      const p99999Latency = getPercentile(latencies, 99.999);

      console.log(`PFCP - Avg: ${avgLatency.toFixed(4)}ms, P99.999: ${p99999Latency.toFixed(4)}ms`);
      
      expect(avgLatency).toBeLessThan(1);
      expect(p99999Latency).toBeLessThan(1);
    });

    test('forwarding rate should be > 99.999%', () => {
      const session = pfcpNode.establishSession('smf-test', {});
      const pdr = pfcpNode.createPDR(session.sessionId, {
        precedence: 10,
        sourceInterface: 'ACCESS',
        ueIpAddress: '10.0.0.1'
      });
      const far = pfcpNode.createFAR(session.sessionId, {
        applyAction: 'FORW'
      });
      pdr.farId = far.farId;

      for (let i = 0; i < 10000; i++) {
        pfcpNode.classifyPacket({
          sourceIp: '10.0.0.1',
          protocol: 17,
          destinationPort: 5000
        });
      }

      const stats = pfcpNode.getStats();
      const forwardingRate = parseFloat(stats.packets.forwardingRate);
      
      console.log(`PFCP Forwarding Rate: ${forwardingRate}% (${stats.packets.forwarded}/${stats.packets.total})`);
      expect(forwardingRate).toBeGreaterThanOrEqual(99.999);
    });
  });

  describe('SRv6 Processing Tests', () => {
    test('SRv6 encapsulation latency should be < 0.5ms', () => {
      srv6Node.allocateSID('end', 'End', {});
      
      const policy = srv6Node.createPolicy('test-policy');
      srv6Node.addCandidatePath(policy.policyId, {
        sidList: ['2001:db8:end::1']
      });
      srv6Node.createSteeringPolicy({
        matchCriteria: { dscp: 46 },
        policyId: policy.policyId
      });

      const latencies = [];
      for (let i = 0; i < 1000; i++) {
        const startTime = process.hrtime.bigint();
        srv6Node.processPacket({
          sourceIp: '10.0.0.1',
          destinationIp: '10.0.1.1',
          dscp: 46
        });
        const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
        latencies.push(latency);
      }

      const avgLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
      
      console.log(`SRv6 - Avg: ${avgLatency.toFixed(4)}ms`);
      expect(avgLatency).toBeLessThan(0.5);
    });
  });

  describe('TSN-5G Integration Tests', () => {
    test('TSN to 5G translation latency should be < 0.5ms', () => {
      tsnIntegration.establishStream({
        pcp: 5,
        vlanId: 100,
        bandwidth: 100000000
      });

      const latencies = [];
      for (let i = 0; i < 1000; i++) {
        const startTime = process.hrtime.bigint();
        tsnIntegration.translateTSNto5G({
          sourceMac: 'aa:bb:cc:dd:ee:01',
          destinationMac: 'aa:bb:cc:dd:ee:02',
          sourceIp: '10.0.0.1',
          destinationIp: '10.0.1.1',
          vlanId: 100,
          pcp: 5,
          protocol: 17,
          payload: { test: true },
          payloadSize: 128
        });
        const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
        latencies.push(latency);
      }

      const avgLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
      
      console.log(`TSN Translation - Avg: ${avgLatency.toFixed(4)}ms`);
      expect(avgLatency).toBeLessThan(0.5);
    });

    test('QoS mapping should be correct for all 8 PCP levels', () => {
      const pcpValues = [0, 1, 2, 3, 4, 5, 6, 7];
      
      pcpValues.forEach(pcp => {
        const result = tsnIntegration.mapTSNto5GQoS({ pcp });
        expect(result.qfi).toBeDefined();
        expect(result.qfi).toBeGreaterThanOrEqual(1);
        expect(result.qfi).toBeLessThanOrEqual(9);
        console.log(`PCP ${pcp} -> QFI ${result.qfi}`);
      });
    });
  });

  describe('End-to-End URLLC Tests', () => {
    test('complete protocol stack processing should be < 1ms', () => {
      const session = pfcpNode.establishSession('smf-test', {});
      const pdr = pfcpNode.createPDR(session.sessionId, {
        precedence: 10,
        sourceInterface: 'ACCESS',
        ueIpAddress: '10.0.0.1'
      });
      const far = pfcpNode.createFAR(session.sessionId, {
        applyAction: 'FORW'
      });
      pdr.farId = far.farId;

      srv6Node.allocateSID('end', 'End', {});
      const policy = srv6Node.createPolicy('test-policy');
      srv6Node.addCandidatePath(policy.policyId, {
        sidList: ['2001:db8:end::1']
      });
      srv6Node.createSteeringPolicy({
        matchCriteria: { dscp: 46 },
        policyId: policy.policyId
      });

      tsnIntegration.establishStream({
        pcp: 5,
        vlanId: 100,
        bandwidth: 100000000
      });

      const latencies = [];
      for (let i = 0; i < 1000; i++) {
        const startTime = process.hrtime.bigint();

        const tsnResult = tsnIntegration.translateTSNto5G({
          sourceMac: 'aa:bb:cc:dd:ee:01',
          destinationMac: 'aa:bb:cc:dd:ee:02',
          sourceIp: '10.0.0.1',
          destinationIp: '10.0.1.1',
          vlanId: 100,
          pcp: 5,
          protocol: 17,
          payload: { sensor: 'temperature', value: 25.5 },
          payloadSize: 64
        });

        const pfcpResult = pfcpNode.classifyPacket(tsnResult);
        expect(pfcpResult).not.toBeNull();
        
        const srv6Result = srv6Node.processPacket(pfcpResult.forwardedPacket);

        const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
        latencies.push(latency);
      }

      const avgLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
      const p99Latency = getPercentile(latencies, 99);
      const p99999Latency = getPercentile(latencies, 99.999);

      console.log(`\n=== End-to-End Latency ===`);
      console.log(`Average: ${avgLatency.toFixed(4)}ms`);
      console.log(`P99: ${p99Latency.toFixed(4)}ms`);
      console.log(`P99.999: ${p99999Latency.toFixed(4)}ms`);
      console.log(`==========================\n`);

      expect(avgLatency).toBeLessThan(1);
      expect(p99999Latency).toBeLessThan(1);
    });
  });

  describe('Throughput Tests', () => {
    test('should handle 1000+ concurrent packet flows', (done) => {
      const session = pfcpNode.establishSession('smf-test', {});
      const pdr = pfcpNode.createPDR(session.sessionId, {
        ueIpAddress: '10.0.0.0/24'
      });
      const far = pfcpNode.createFAR(session.sessionId, {
        applyAction: 'FORW'
      });
      pdr.farId = far.farId;

      const startTime = Date.now();
      const packetCount = 100000;
      
      for (let i = 0; i < packetCount; i++) {
        pfcpNode.classifyPacket({
          sourceIp: `10.0.${Math.floor(i / 255)}.${i % 255}`,
          protocol: 17,
          destinationPort: 5000,
          payload: { data: `packet-${i}` },
          payloadSize: 64
        });
      }

      const duration = (Date.now() - startTime) / 1000;
      const pps = packetCount / duration;

      console.log(`Throughput: ${pps.toFixed(0)} packets/sec (${packetCount} packets in ${duration.toFixed(2)}s)`);
      
      expect(pps).toBeGreaterThan(10000);
      done();
    }, 10000);
  });
});

function getPercentile(arr, p) {
  if (arr.length === 0) return 0;
  const sorted = [...arr].sort((a, b) => a - b);
  const index = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.min(index, sorted.length - 1)];
}
