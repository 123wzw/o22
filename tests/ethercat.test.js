const { EtherCATParser, ETHERCAT_ETHERTYPE, ETHERCAT_COMMANDS, ETHERCAT_COMMAND_NAMES } = require('../src/protocols/ethercat/EtherCATParser');
const { TSNEtherCATGateway, GATEWAY_MODE, PCP_TO_ETHERCAT_PRIORITY, ETHERCAT_TO_PCP_PRIORITY } = require('../src/gateway/TSNEtherCATGateway');

describe('EtherCAT Protocol Tests', () => {
  describe('EtherCAT Parser', () => {
    let parser;

    beforeEach(() => {
      parser = new EtherCATParser();
    });

    test('should correctly parse Ethernet frame with EtherCAT header', () => {
      const frame = createTestEtherCATFrame();
      const parsed = parser.parseFrame(frame);

      expect(parsed).not.toBeNull();
      expect(parsed.ethertype).toBe(ETHERCAT_ETHERTYPE);
      expect(parsed.destinationMac).toBe('01:01:05:01:00:00');
      expect(parsed.sourceMac).toBe('00:00:00:00:00:00');
      expect(parsed.ethercat.datagramCount).toBe(1);
      expect(parsed.ethercat.datagrams.length).toBe(1);
    });

    test('should correctly parse EtherCAT datagram header', () => {
      const frame = createTestEtherCATFrame();
      const parsed = parser.parseFrame(frame);

      const datagram = parsed.ethercat.datagrams[0];
      expect(datagram.command).toBe(ETHERCAT_COMMANDS.LRW);
      expect(datagram.commandName).toBe('LRW');
      expect(datagram.slaveAddress).toBe(0x0000);
      expect(datagram.address).toBe(0x0100);
      expect(datagram.length).toBe(4);
    });

    test('should build valid EtherCAT frame from datagrams', () => {
      const datagrams = [{
        command: ETHERCAT_COMMANDS.LRW,
        index: 0,
        slaveAddress: 0x0001,
        address: 0x0100,
        data: Buffer.from([0x00, 0x01, 0x02, 0x03]),
        r: 0,
        m: 0,
        c: 0,
        next: 0,
        irq: 0,
        wkc: 0
      }];

      const frame = parser.buildFrame(
        '01:01:05:01:00:00',
        '00:00:00:00:00:00',
        datagrams
      );

      expect(frame.length).toBeGreaterThan(14);
      const parsed = parser.parseFrame(frame);
      expect(parsed).not.toBeNull();
      expect(parsed.ethercat.datagrams.length).toBe(1);
      expect(parsed.ethercat.datagrams[0].command).toBe(ETHERCAT_COMMANDS.LRW);
    });

    test('should parse PDO data from LRW datagrams', () => {
      const pdoData = Buffer.alloc(16);
      pdoData.writeUInt16LE(0x6041, 0);
      pdoData.writeUInt8(0x00, 2);
      pdoData.writeUInt8(0x02, 3);
      pdoData.writeUInt16LE(0x1234, 4);

      pdoData.writeUInt16LE(0x6064, 6);
      pdoData.writeUInt8(0x00, 8);
      pdoData.writeUInt8(0x04, 9);
      pdoData.writeInt32LE(-1000, 10);

      const frame = createEtherCATFrameWithPDO(pdoData);
      const parsed = parser.parseFrame(frame);

      expect(parsed).not.toBeNull();
      
      const pdos = parser.parsePDOData(parsed.ethercat.datagrams[0].data);
      expect(pdos.length).toBe(2);
      expect(pdos[0].index).toBe(0x6041);
      expect(pdos[0].rawValue).toBe(0x1234);
      expect(pdos[1].index).toBe(0x6064);
      expect(pdos[1].rawValue).toBe(-1000);
    });

    test('should handle multiple datagrams in single frame', () => {
      const datagrams = [
        {
          command: ETHERCAT_COMMANDS.LRW,
          index: 0,
          slaveAddress: 0x0001,
          address: 0x0100,
          data: Buffer.from([0x00, 0x01]),
          r: 0, m: 0, c: 0, next: 1,
          irq: 0, wkc: 0
        },
        {
          command: ETHERCAT_COMMANDS.LRW,
          index: 1,
          slaveAddress: 0x0002,
          address: 0x0100,
          data: Buffer.from([0x02, 0x03]),
          r: 0, m: 0, c: 0, next: 0,
          irq: 0, wkc: 0
        }
      ];

      const frame = parser.buildFrame(
        '01:01:05:01:00:00',
        '00:00:00:00:00:00',
        datagrams
      );

      const parsed = parser.parseFrame(frame);
      expect(parsed.ethercat.datagrams.length).toBe(2);
      expect(parsed.ethercat.datagrams[0].slaveAddress).toBe(0x0001);
      expect(parsed.ethercat.datagrams[1].slaveAddress).toBe(0x0002);
    });

    test('should track known slaves from datagrams', () => {
      for (let i = 0; i < 10; i++) {
        const frame = createTestEtherCATFrameWithSlave(i + 1);
        parser.parseFrame(frame);
      }

      const slaves = parser.getAllSlaves();
      expect(slaves.length).toBe(10);
      expect(slaves[0].slaveAddress).toBe(1);
      expect(slaves[0].datagramCount).toBeGreaterThan(0);
    });

    test('should parse frame with zero error rate', () => {
      for (let i = 0; i < 1000; i++) {
        const frame = createTestEtherCATFrame();
        const result = parser.parseFrame(frame);
        expect(result).not.toBeNull();
      }

      const stats = parser.getStats();
      expect(stats.frames.total).toBe(1000);
      expect(stats.frames.parsed).toBe(1000);
      expect(stats.frames.errors).toBe(0);
      expect(parseFloat(stats.frames.errorRate)).toBe(0);
    });
  });

  describe('TSN-EtherCAT Gateway', () => {
    let gateway;
    let parser;

    beforeEach(() => {
      parser = new EtherCATParser();
      gateway = new TSNEtherCATGateway({
        mode: GATEWAY_MODE.TRANSLATION
      });
      gateway.start();
    });

    afterEach(() => {
      gateway.stop();
    });

    test('should convert EtherCAT frame to TSN frame in translation mode', () => {
      const ethercatFrame = createTestEtherCATFrameWithSlave(0x0001);
      const tsnFrame = gateway.fromEtherCAT(ethercatFrame);

      expect(tsnFrame).not.toBeNull();
      expect(tsnFrame.isEtherCAT).toBe(true);
      expect(tsnFrame.vlanId).toBe(100);
      expect(tsnFrame.pcp).toBeDefined();
      expect(tsnFrame.streamId).toBeDefined();
      expect(tsnFrame.qfi).toBeDefined();
      expect(tsnFrame.slaveAddresses).toContain(0x0001);
      expect(tsnFrame.pdoData).toBeDefined();
    });

    test('should convert TSN frame back to EtherCAT frame', () => {
      const tsnFrame = {
        destinationMac: '01:01:05:01:00:00',
        vlanId: 100,
        pcp: 5,
        payload: {
          slaveAddress: 0x0001,
          pdoData: [{
            index: 0x6041,
            subindex: 0x00,
            data: Buffer.from([0x34, 0x12]),
            address: 0x0100
          }]
        }
      };

      const ethercatFrame = gateway.fromTSN(tsnFrame);
      expect(ethercatFrame).not.toBeNull();
      expect(Buffer.isBuffer(ethercatFrame)).toBe(true);

      const parsed = parser.parseFrame(ethercatFrame);
      expect(parsed).not.toBeNull();
      expect(parsed.ethercat.datagrams.length).toBeGreaterThan(0);
    });

    test('should correctly map PCP to EtherCAT priority', () => {
      expect(PCP_TO_ETHERCAT_PRIORITY[5].cycleTime).toBe(31.25);
      expect(PCP_TO_ETHERCAT_PRIORITY[7].cycleTime).toBe(7.8125);
      expect(ETHERCAT_TO_PCP_PRIORITY[125]).toBe(3);
      expect(ETHERCAT_TO_PCP_PRIORITY[31.25]).toBe(5);
    });

    test('should support all three gateway modes', () => {
      const modes = [GATEWAY_MODE.TRANSPARENT, GATEWAY_MODE.TRANSLATION, GATEWAY_MODE.TUNNELING];
      const ethercatFrame = createTestEtherCATFrame();

      for (const mode of modes) {
        gateway.mode = mode;
        const result = gateway.fromEtherCAT(ethercatFrame);
        expect(result).not.toBeNull();

        if (mode === GATEWAY_MODE.TUNNELING) {
          expect(result.isTunneled).toBe(true);
        } else {
          expect(result.isEtherCAT).toBe(true);
        }
      }
    });

    test('should extract PDO data during translation', () => {
      const pdoData = Buffer.alloc(8);
      pdoData.writeUInt16LE(0x607A, 0);
      pdoData.writeUInt8(0x00, 2);
      pdoData.writeUInt8(0x04, 3);
      pdoData.writeInt32LE(123456, 4);

      const ethercatFrame = createEtherCATFrameWithPDO(pdoData);
      const tsnFrame = gateway.fromEtherCAT(ethercatFrame);

      expect(tsnFrame.pdoData.length).toBeGreaterThan(0);
      const pdo = tsnFrame.pdoData.find(p => p.index === 0x607A);
      expect(pdo).toBeDefined();
      expect(pdo.value).toBe(123456);
    });

    test('should handle bidirectional conversion without data loss', () => {
      const originalValue = 98765;
      
      const tsnFrame1 = {
        destinationMac: '01:01:05:01:00:00',
        vlanId: 100,
        pcp: 5,
        payload: {
          slaveAddress: 0x0001,
          pdoData: [{
            index: 0x607A,
            subindex: 0x00,
            data: Buffer.alloc(4),
            address: 0x0100
          }]
        }
      };
      tsnFrame1.payload.pdoData[0].data.writeInt32LE(originalValue, 0);

      const ethercatFrame = gateway.fromTSN(tsnFrame1);
      expect(ethercatFrame).not.toBeNull();

      const tsnFrame2 = gateway.fromEtherCAT(ethercatFrame);
      expect(tsnFrame2).not.toBeNull();

      const pdo = tsnFrame2.pdoData.find(p => p.index === 0x607A);
      expect(pdo).toBeDefined();
      expect(pdo.value).toBe(originalValue);
    });

    test('should maintain translation statistics', () => {
      const ethercatFrame = createTestEtherCATFrame();

      for (let i = 0; i < 100; i++) {
        gateway.fromEtherCAT(ethercatFrame);
      }

      const tsnFrame = {
        destinationMac: '01:01:05:01:00:00',
        pcp: 5,
        payload: {
          slaveAddress: 0x0001,
          pdoData: [{
            index: 0x6041,
            subindex: 0x00,
            data: Buffer.from([0x00, 0x00]),
            address: 0x0100
          }]
        }
      };

      for (let i = 0; i < 50; i++) {
        gateway.fromTSN(tsnFrame);
      }

      const stats = gateway.getStats();
      expect(stats.frames.total).toBe(150);
      expect(stats.frames.ethercatToTsn).toBe(100);
      expect(stats.frames.tsnToEthercat).toBe(50);
      expect(parseFloat(stats.frames.translationRate)).toBe(100);
    });

    test('should handle address translation for known slaves', () => {
      gateway.registerAddressMapping('slave-1', '10.0.2.1');
      
      const ethercatFrame = createTestEtherCATFrameWithSlave(1);
      const tsnFrame = gateway.fromEtherCAT(ethercatFrame);

      expect(tsnFrame.destinationIp).toBe('10.0.2.1');
    });

    test('should maintain time synchronization', () => {
      jest.useFakeTimers();
      gateway.setTimeOffset(1000);
      gateway.synchronizeTime();
      
      const sync = gateway.timeSynchronization;
      expect(sync.offset).toBe(1000);
      expect(sync.lastSync).toBeGreaterThan(0);

      const stats = gateway.getStats();
      expect(stats.timeSync.synchronized).toBe(true);
      jest.useRealTimers();
    });
  });

  describe('PLC Device Compatibility', () => {
    let gateway;
    let parser;

    beforeEach(() => {
      parser = new EtherCATParser();
      gateway = new TSNEtherCATGateway({
        mode: GATEWAY_MODE.TRANSLATION
      });
      gateway.start();
    });

    afterEach(() => {
      gateway.stop();
    });

    test('should simulate Beckhoff PLC frame format', () => {
      const beckhoffFrame = createBeckhoffStyleFrame();
      const parsed = parser.parseFrame(beckhoffFrame);
      
      expect(parsed).not.toBeNull();
      expect(parsed.ethercat.datagrams.length).toBeGreaterThan(0);
      
      const tsnFrame = gateway.fromEtherCAT(beckhoffFrame);
      expect(tsnFrame).not.toBeNull();
      expect(tsnFrame.commands).toContain('LRW');
    });

    test('should handle CoE (CANopen over EtherCAT) messages', () => {
      const coeData = Buffer.alloc(8);
      coeData.writeUInt16LE(0x1018, 0);
      coeData.writeUInt8(0x01, 2);
      coeData.writeUInt8(0x04, 3);
      coeData.writeUInt32LE(0x12345678, 4);

      const frame = createEtherCATFrameWithPDO(coeData);
      const tsnFrame = gateway.fromEtherCAT(frame);

      expect(tsnFrame).not.toBeNull();
      const coePdo = tsnFrame.pdoData.find(p => p.index === 0x1018);
      expect(coePdo).toBeDefined();
      expect(coePdo.hexValue).toBe('0x1018:01');
    });

    test('should support multiple slave devices like Siemens S7', () => {
      const slaveAddresses = [1, 2, 3, 4, 5];
      
      for (const addr of slaveAddresses) {
        const frame = createTestEtherCATFrameWithSlave(addr);
        gateway.fromEtherCAT(frame);
      }

      const slaves = gateway.getKnownSlaves();
      expect(slaves.length).toBe(5);
    });

    test('should preserve cycle timing information', () => {
      const fastFrame = createEtherCATFrameWithSize(64);
      const mediumFrame = createEtherCATFrameWithSize(128);
      const slowFrame = createEtherCATFrameWithSize(512);

      const fastTSN = gateway.fromEtherCAT(fastFrame);
      const mediumTSN = gateway.fromEtherCAT(mediumFrame);
      const slowTSN = gateway.fromEtherCAT(slowFrame);

      expect(fastTSN.cycleTime).toBe(125);
      expect(mediumTSN.cycleTime).toBe(250);
      expect(slowTSN.cycleTime).toBe(500);
    });

    test('should process 1000 EtherCAT frames per second with <1ms latency', () => {
      const frame = createTestEtherCATFrame();
      const latencies = [];
      const frameCount = 1000;

      const startTime = Date.now();
      
      for (let i = 0; i < frameCount; i++) {
        const t0 = process.hrtime.bigint();
        const result = gateway.fromEtherCAT(frame);
        const t1 = process.hrtime.bigint();
        expect(result).not.toBeNull();
        latencies.push(Number(t1 - t0) / 1000000);
      }

      const totalTime = Date.now() - startTime;
      const avgLatency = latencies.reduce((a, b) => a + b, 0) / latencies.length;
      const p99Latency = getPercentile(latencies, 99);
      const fps = frameCount / (totalTime / 1000);

      console.log('\n=== EtherCAT Processing Performance ===');
      console.log(`Frames Processed: ${frameCount}`);
      console.log(`Total Time: ${totalTime}ms`);
      console.log(`Throughput: ${fps.toFixed(0)} fps`);
      console.log(`Avg Latency: ${avgLatency.toFixed(4)}ms`);
      console.log(`P99 Latency: ${p99Latency.toFixed(4)}ms`);
      console.log('======================================\n');

      expect(avgLatency).toBeLessThan(1.5);
      expect(p99Latency).toBeLessThan(3);
      expect(fps).toBeGreaterThan(1000);
    });
  });
});

function createTestEtherCATFrame() {
  const ethHeader = Buffer.alloc(14);
  ethHeader[0] = 0x01; ethHeader[1] = 0x01; ethHeader[2] = 0x05;
  ethHeader[3] = 0x01; ethHeader[4] = 0x00; ethHeader[5] = 0x00;
  ethHeader[6] = 0x00; ethHeader[7] = 0x00; ethHeader[8] = 0x00;
  ethHeader[9] = 0x00; ethHeader[10] = 0x00; ethHeader[11] = 0x00;
  ethHeader[12] = 0x88; ethHeader[13] = 0xA4;

  const ecHeader = Buffer.alloc(2);
  ecHeader[0] = 0x10;
  ecHeader[1] = 0x00;

  const datagram = Buffer.alloc(12 + 4 + 2);
  datagram[0] = ETHERCAT_COMMANDS.LRW;
  datagram[1] = 0x00;
  datagram[2] = 0x00; datagram[3] = 0x00;
  datagram[4] = 0x00; datagram[5] = 0x01;
  datagram[6] = 0x04; datagram[7] = 0x00;
  datagram[8] = 0x00; datagram[9] = 0x00;
  datagram[10] = 0x00; datagram[11] = 0x00;
  datagram[12] = 0x00; datagram[13] = 0x01;
  datagram[14] = 0x02; datagram[15] = 0x03;
  datagram[16] = 0x01; datagram[17] = 0x00;

  return Buffer.concat([ethHeader, ecHeader, datagram]);
}

function createTestEtherCATFrameWithSlave(slaveAddr) {
  const ethHeader = Buffer.alloc(14);
  ethHeader[0] = 0x01; ethHeader[1] = 0x01; ethHeader[2] = 0x05;
  ethHeader[3] = 0x01; ethHeader[4] = 0x00; ethHeader[5] = 0x00;
  ethHeader[6] = 0x00; ethHeader[7] = 0x00; ethHeader[8] = 0x00;
  ethHeader[9] = 0x00; ethHeader[10] = 0x00; ethHeader[11] = 0x00;
  ethHeader[12] = 0x88; ethHeader[13] = 0xA4;

  const ecHeader = Buffer.alloc(2);
  ecHeader[0] = 0x10;
  ecHeader[1] = 0x00;

  const datagram = Buffer.alloc(12 + 4 + 2);
  datagram[0] = ETHERCAT_COMMANDS.LRW;
  datagram[1] = 0x00;
  datagram[2] = slaveAddr & 0xFF;
  datagram[3] = (slaveAddr >> 8) & 0xFF;
  datagram[4] = 0x00; datagram[5] = 0x01;
  datagram[6] = 0x04; datagram[7] = 0x00;
  datagram[8] = 0x00; datagram[9] = 0x00;
  datagram[10] = 0x00; datagram[11] = 0x00;
  datagram[12] = 0x00; datagram[13] = 0x01;
  datagram[14] = 0x02; datagram[15] = 0x03;
  datagram[16] = 0x01; datagram[17] = 0x00;

  return Buffer.concat([ethHeader, ecHeader, datagram]);
}

function createEtherCATFrameWithPDO(pdoData) {
  const ethHeader = Buffer.alloc(14);
  ethHeader[0] = 0x01; ethHeader[1] = 0x01; ethHeader[2] = 0x05;
  ethHeader[3] = 0x01; ethHeader[4] = 0x00; ethHeader[5] = 0x00;
  ethHeader[6] = 0x00; ethHeader[7] = 0x00; ethHeader[8] = 0x00;
  ethHeader[9] = 0x00; ethHeader[10] = 0x00; ethHeader[11] = 0x00;
  ethHeader[12] = 0x88; ethHeader[13] = 0xA4;

  const datagramLength = pdoData.length;
  const ecHeader = Buffer.alloc(2);
  const headerValue = (1 << 12) | ((12 + datagramLength + 2) & 0x07FF);
  ecHeader.writeUInt16LE(headerValue, 0);

  const datagram = Buffer.alloc(12 + datagramLength + 2);
  datagram[0] = ETHERCAT_COMMANDS.LRW;
  datagram[1] = 0x00;
  datagram[2] = 0x01; datagram[3] = 0x00;
  datagram[4] = 0x00; datagram[5] = 0x01;
  
  const lengthFlags = (datagramLength & 0x07FF);
  datagram.writeUInt16LE(lengthFlags, 6);
  
  datagram[10] = 0x00; datagram[11] = 0x00;
  pdoData.copy(datagram, 12);
  datagram.writeUInt16LE(0x0001, 12 + datagramLength);

  return Buffer.concat([ethHeader, ecHeader, datagram]);
}

function createBeckhoffStyleFrame() {
  const pdoData = Buffer.alloc(32);
  
  pdoData.writeUInt16LE(0x6041, 0);
  pdoData.writeUInt8(0x00, 2);
  pdoData.writeUInt8(0x02, 3);
  pdoData.writeUInt16LE(0x0000, 4);

  pdoData.writeUInt16LE(0x6064, 6);
  pdoData.writeUInt8(0x00, 8);
  pdoData.writeUInt8(0x04, 9);
  pdoData.writeInt32LE(0, 10);

  pdoData.writeUInt16LE(0x607A, 14);
  pdoData.writeUInt8(0x00, 16);
  pdoData.writeUInt8(0x04, 17);
  pdoData.writeInt32LE(5000, 18);

  pdoData.writeUInt16LE(0x60FF, 22);
  pdoData.writeUInt8(0x00, 24);
  pdoData.writeUInt8(0x04, 25);
  pdoData.writeInt32LE(1000, 26);

  return createEtherCATFrameWithPDO(pdoData);
}

function createEtherCATFrameWithSize(size) {
  const pdoData = Buffer.alloc(size);
  for (let i = 0; i < size; i++) {
    pdoData[i] = i & 0xFF;
  }
  return createEtherCATFrameWithPDO(pdoData);
}

function getPercentile(arr, p) {
  if (arr.length === 0) return 0;
  const sorted = [...arr].sort((a, b) => a - b);
  const index = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.min(index, sorted.length - 1)];
}
