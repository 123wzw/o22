const { EDFScheduler, PriorityTask } = require('../src/scheduler/EDFScheduler');
const { TSNEtherCATGateway, GATEWAY_MODE } = require('../src/gateway/TSNEtherCATGateway');
const { EtherCATParser } = require('../src/protocols/ethercat/EtherCATParser');
const PFCPNode = require('../src/protocols/pfcp/PFCPNode');
const SRv6Node = require('../src/protocols/srv6/SRv6Node');
const TSN5GIntegration = require('../src/protocols/tsn/TSN5GIntegration');

describe('High Load Stress Tests', () => {
  describe('EDF Scheduler Under Load', () => {
    let scheduler;

    beforeEach(() => {
      scheduler = new EDFScheduler({
        schedulingInterval: 10,
        preemptionEnabled: true
      });
    });

    afterEach(() => {
      scheduler.stop();
      scheduler.clear();
    });

    test('should handle 10000 concurrent tasks with <1ms average latency', (done) => {
      const taskCount = 10000;
      const latencies = [];
      let completedTasks = 0;

      const testStart = Date.now();

      for (let i = 0; i < taskCount; i++) {
        const priority = Math.floor(Math.random() * 4);
        const relativeDeadline = 1 + Math.random() * 100;
        const executionTime = 0.1 + Math.random() * 1;

        const task = {
          name: `stress-task-${i}`,
          priority,
          relativeDeadline,
          executionTime,
          payload: { taskId: i, data: `data-${i}` }
        };

        scheduler.submitTask({
          ...task,
          callback: (err, result) => {
            completedTasks++;
            if (result) {
              latencies.push(result.latency);
            }

            if (completedTasks === taskCount) {
              const totalTime = Date.now() - testStart;
              const avgLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
              const p99Latency = getPercentile(latencies, 99);
              const p99999Latency = getPercentile(latencies, 99.999);
              const throughput = taskCount / (totalTime / 1000);

              console.log('\n=== EDF Scheduler Stress Test Results ===');
              console.log(`Total Tasks: ${taskCount}`);
              console.log(`Total Time: ${totalTime}ms`);
              console.log(`Throughput: ${throughput.toFixed(0)} tasks/sec`);
              console.log(`Avg Latency: ${avgLatency.toFixed(4)}ms`);
              console.log(`P99 Latency: ${p99Latency.toFixed(4)}ms`);
              console.log(`P99.999 Latency: ${p99999Latency.toFixed(4)}ms`);
              console.log(`Missed Deadlines: ${scheduler.stats.missedDeadlines}`);
              console.log(`Deadline Miss Rate: ${(scheduler.stats.missedDeadlines / taskCount * 100).toFixed(4)}%`);
              console.log('========================================\n');

              expect(avgLatency).toBeLessThan(1);
              expect(p99999Latency).toBeLessThan(5);
              expect(scheduler.stats.missedDeadlines / taskCount).toBeLessThan(0.00001);
              done();
            }
          }
        });
      }

      scheduler.start();
    }, 30000);

    test('should prioritize URLLC traffic over background traffic', (done) => {
      const urllcCount = 1000;
      const backgroundCount = 5000;
      const urllcLatencies = [];
      const backgroundLatencies = [];
      let completed = 0;
      const totalTasks = urllcCount + backgroundCount;

      for (let i = 0; i < backgroundCount; i++) {
        scheduler.submitTask(PriorityTask.createLowPriorityTask(
          { type: 'background', id: i },
          (err, result) => {
            if (result) backgroundLatencies.push(result.latency);
            completed++;
            if (completed === totalTasks) verifyResults();
          }
        ));
      }

      setTimeout(() => {
        for (let i = 0; i < urllcCount; i++) {
          scheduler.submitTask(PriorityTask.createUrgentTask(
            { type: 'urllc', id: i },
            (err, result) => {
              if (result) urllcLatencies.push(result.latency);
              completed++;
              if (completed === totalTasks) verifyResults();
            }
          ));
        }
      }, 100);

      function verifyResults() {
        const urllcAvg = urllcLatencies.reduce((a, b) => a + b, 0) / urllcLatencies.length;
        const bgAvg = backgroundLatencies.reduce((a, b) => a + b, 0) / backgroundLatencies.length;

        console.log('\n=== Priority Preemption Test ===');
        console.log(`URLLC Tasks: ${urllcCount}, Avg Latency: ${urllcAvg.toFixed(4)}ms`);
        console.log(`Background Tasks: ${backgroundCount}, Avg Latency: ${bgAvg.toFixed(4)}ms`);
        console.log(`Priority Advantage: ${(bgAvg / urllcAvg).toFixed(2)}x faster for URLLC`);
        console.log('================================\n');

        expect(urllcAvg).toBeLessThan(bgAvg);
        expect(urllcAvg).toBeLessThan(1);
        done();
      }

      scheduler.start();
    }, 30000);

    test('should maintain latency stability under sustained load', (done) => {
      const duration = 10000;
      const taskInterval = 1;
      const latencies = [];
      const timeBuckets = new Map();
      let taskId = 0;

      scheduler.start();

      const interval = setInterval(() => {
        for (let i = 0; i < 10; i++) {
          const priority = Math.random() > 0.7 ? 0 : Math.floor(Math.random() * 4);
          const deadline = priority === 0 ? 1 : 10 + Math.random() * 50;
          
          scheduler.submitTask({
            name: `sustained-${taskId++}`,
            priority,
            relativeDeadline: deadline,
            executionTime: 0.5,
            callback: (err, result) => {
              if (result) {
                latencies.push(result.latency);
                const bucket = Math.floor(Date.now() / 1000);
                if (!timeBuckets.has(bucket)) {
                  timeBuckets.set(bucket, []);
                }
                timeBuckets.get(bucket).push(result.latency);
              }
            }
          });
        }
      }, taskInterval);

      setTimeout(() => {
        clearInterval(interval);

        setTimeout(() => {
          scheduler.stop();

          const bucketStats = [];
          for (const [bucket, values] of timeBuckets) {
            const avg = values.reduce((a, b) => a + b, 0) / values.length;
            const p99 = getPercentile(values, 99);
            bucketStats.push({ bucket, avg, p99, count: values.length });
          }

          const overallAvg = latencies.reduce((a, b) => a + b, 0) / latencies.length;
          const variances = bucketStats.map(b => Math.abs(b.avg - overallAvg));
          const maxVariance = Math.max(...variances);

          console.log('\n=== Sustained Load Stability Test ===');
          console.log(`Duration: ${duration}ms`);
          console.log(`Total Tasks: ${taskId}`);
          console.log(`Overall Avg Latency: ${overallAvg.toFixed(4)}ms`);
          console.log(`Max Latency Variance: ${maxVariance.toFixed(4)}ms`);
          console.log(`Tasks per second: ~${(taskId / (duration / 1000)).toFixed(0)}`);
          console.log('====================================\n');

          expect(maxVariance).toBeLessThan(2);
          expect(overallAvg).toBeLessThan(1);
          done();
        }, 2000);
      }, duration);
    }, 15000);
  });

  describe('Full Protocol Stack Under Load', () => {
    let pfcpNode, srv6Node, tsnIntegration, scheduler;

    beforeEach(() => {
      pfcpNode = new PFCPNode('test-upf');
      srv6Node = new SRv6Node('test-srv6');
      tsnIntegration = new TSN5GIntegration();
      tsnIntegration.initializeQoSMapping();
      scheduler = new EDFScheduler({ schedulingInterval: 10 });

      const session = pfcpNode.establishSession('smf-test', {});
      const pdr = pfcpNode.createPDR(session.sessionId, {
        precedence: 10,
        sourceInterface: 'ACCESS',
        ueIpAddress: '10.0.0.0/24'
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
    });

    test('full stack processing of 50000 packets should maintain <1ms latency', (done) => {
      const packetCount = 50000;
      const latencies = [];
      let processed = 0;

      const testStart = Date.now();

      function processNextPacket() {
        if (processed >= packetCount) {
          const totalTime = Date.now() - testStart;
          const avgLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
          const p99Latency = getPercentile(latencies, 99);
          const p99999Latency = getPercentile(latencies, 99.999);
          const throughput = packetCount / (totalTime / 1000);

          console.log('\n=== Full Protocol Stack Stress Test ===');
          console.log(`Total Packets: ${packetCount}`);
          console.log(`Total Time: ${totalTime}ms`);
          console.log(`Throughput: ${throughput.toFixed(0)} packets/sec`);
          console.log(`Avg Latency: ${avgLatency.toFixed(4)}ms`);
          console.log(`P99 Latency: ${p99Latency.toFixed(4)}ms`);
          console.log(`P99.999 Latency: ${p99999Latency.toFixed(4)}ms`);
          console.log('========================================\n');

          expect(avgLatency).toBeLessThan(1);
          expect(p99999Latency).toBeLessThan(5);
          done();
          return;
        }

        const startTime = process.hrtime.bigint();
        const qosProfile = Math.random() > 0.3 ? 'urllc' : 'embb';

        const packet = {
          sourceIp: `10.0.0.${processed % 255}`,
          destinationIp: '10.0.1.1',
          protocol: 17,
          sourcePort: 5000,
          destinationPort: 5000,
          payload: { sensor: `sensor-${processed % 1000}`, value: Math.random() * 100 },
          payloadSize: 64,
          dscp: qosProfile === 'urllc' ? 46 : 0,
          qfi: qosProfile === 'urllc' ? 9 : 8,
          qosProfile
        };

        scheduler.submitTask(PriorityTask.createPacketProcessingTask(
          packet,
          qosProfile,
          (err, result) => {
            const pfcpResult = pfcpNode.classifyPacket(packet);
            if (pfcpResult) {
              srv6Node.processPacket(pfcpResult.forwardedPacket);
            }
            const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
            latencies.push(latency);
            processed++;
            setImmediate(processNextPacket);
          }
        ));
      }

      scheduler.start();
      for (let i = 0; i < 100; i++) {
        processNextPacket();
      }
    }, 60000);
  });
});

function getPercentile(arr, p) {
  if (arr.length === 0) return 0;
  const sorted = [...arr].sort((a, b) => a - b);
  const index = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.min(index, sorted.length - 1)];
}
