const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

const ETHERCAT_ETHERTYPE = 0x88A4;
const ETHERCAT_HEADER_SIZE = 2;

const ETHERCAT_COMMANDS = {
  NOP: 0,
  APRD: 1,
  APWR: 2,
  APRW: 3,
  FPRD: 4,
  FPWR: 5,
  FPRW: 6,
  BRD: 7,
  BWR: 8,
  BRW: 9,
  LRD: 10,
  LWR: 11,
  LRW: 12,
  ARMW: 13,
  FRMW: 14
};

const ETHERCAT_COMMAND_NAMES = {
  0: 'NOP',
  1: 'APRD',
  2: 'APWR',
  3: 'APRW',
  4: 'FPRD',
  5: 'FPWR',
  6: 'FPRW',
  7: 'BRD',
  8: 'BWR',
  9: 'BRW',
  10: 'LRD',
  11: 'LWR',
  12: 'LRW',
  13: 'ARMW',
  14: 'FRMW'
};

class EtherCATParser extends EventEmitter {
  constructor(options = {}) {
    super();
    this.parserId = options.parserId || 'ethercat-parser-001';
    this.logger = options.logger || console;
    this.stats = {
      totalFrames: 0,
      parsedFrames: 0,
      errorFrames: 0,
      bytesProcessed: 0,
      datagramCount: 0,
      latency: []
    };
    this.knownSlaves = new Map();
    this.processDataObjects = new Map();
    this.coeObjects = new Map();
  }

  parseFrame(rawFrame) {
    const startTime = process.hrtime.bigint();
    this.stats.totalFrames++;

    try {
      const frame = this.parseEthernetFrame(rawFrame);
      
      if (frame.ethertype !== ETHERCAT_ETHERTYPE) {
        this.logger.debug(`Not an EtherCAT frame, ethertype: 0x${frame.ethertype.toString(16)}`);
        return null;
      }

      const ethercatFrame = this.parseEtherCATPayload(frame.payload);
      const fullFrame = {
        ...frame,
        ethercat: ethercatFrame,
        parsedAt: Date.now()
      };

      this.stats.parsedFrames++;
      this.stats.bytesProcessed += rawFrame.length;

      const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
      this.stats.latency.push(latency);
      if (this.stats.latency.length > 10000) {
        this.stats.latency.shift();
      }

      this.emit('frame:parsed', fullFrame);
      this.emit('datagram:count', ethercatFrame.datagrams.length);

      ethercatFrame.datagrams.forEach(datagram => {
        this.processDatagram(datagram, fullFrame);
      });

      return fullFrame;
    } catch (error) {
      this.stats.errorFrames++;
      this.emit('frame:error', { error, rawFrame });
      this.logger.warn(`Error parsing EtherCAT frame: ${error.message}`);
      return null;
    }
  }

  parseEthernetFrame(rawFrame) {
    if (rawFrame.length < 14) {
      throw new Error('Frame too short for Ethernet header');
    }

    const destinationMac = this.macToString(rawFrame.slice(0, 6));
    const sourceMac = this.macToString(rawFrame.slice(6, 12));
    const ethertype = rawFrame.readUInt16BE(12);
    const payload = rawFrame.slice(14);

    return {
      frameId: uuidv4(),
      destinationMac,
      sourceMac,
      ethertype,
      payload,
      frameLength: rawFrame.length,
      timestamp: Date.now()
    };
  }

  parseEtherCATPayload(payload) {
    if (payload.length < ETHERCAT_HEADER_SIZE) {
      throw new Error('Payload too short for EtherCAT header');
    }

    const header = payload.readUInt16LE(0);
    const length = header & 0x07FF;
    
    let offset = 2;
    const datagrams = [];
    let hasMoreDatagrams = true;

    while (hasMoreDatagrams && offset < payload.length) {
      try {
        const datagram = this.parseDatagram(payload, offset);
        datagrams.push(datagram);
        this.stats.datagramCount++;
        
        hasMoreDatagrams = datagram.next !== 0;
        offset += 12 + datagram.data.length + 2;
      } catch (e) {
        hasMoreDatagrams = false;
      }
    }

    return {
      header,
      datagramCount: datagrams.length,
      length,
      datagrams
    };
  }

  parseDatagram(payload, offset) {
    if (payload.length < offset + 12) {
      throw new Error('Payload too short for EtherCAT datagram header');
    }

    const command = payload.readUInt8(offset);
    const index = payload.readUInt8(offset + 1);
    const slaveAddress = payload.readUInt16LE(offset + 2);
    const address = payload.readUInt16LE(offset + 4);
    const length = payload.readUInt16LE(offset + 6) & 0x07FF;
    const r = (payload.readUInt16LE(offset + 6) >> 11) & 0x01;
    const m = (payload.readUInt16LE(offset + 6) >> 12) & 0x01;
    const c = (payload.readUInt16LE(offset + 6) >> 13) & 0x01;
    const next = (payload.readUInt16LE(offset + 6) >> 14) & 0x03;
    const irq = payload.readUInt16LE(offset + 10);

    const data = payload.slice(offset + 12, offset + 12 + length);
    const wkc = payload.readUInt16LE(offset + 12 + length);

    return {
      command,
      commandName: ETHERCAT_COMMAND_NAMES[command] || 'UNKNOWN',
      index,
      slaveAddress,
      address,
      length,
      r,
      m,
      c,
      next,
      irq,
      data,
      wkc,
      parsedAt: Date.now()
    };
  }

  processDatagram(datagram, frame) {
    this.emit('datagram:parsed', { datagram, frame });

    if (datagram.command === ETHERCAT_COMMANDS.LRW) {
      this.processProcessData(datagram);
    }

    if (datagram.slaveAddress > 0 && datagram.slaveAddress < 65535) {
      if (!this.knownSlaves.has(datagram.slaveAddress)) {
        this.knownSlaves.set(datagram.slaveAddress, {
          slaveAddress: datagram.slaveAddress,
          firstSeen: Date.now(),
          lastSeen: Date.now(),
          datagramCount: 1
        });
      } else {
        const slave = this.knownSlaves.get(datagram.slaveAddress);
        slave.lastSeen = Date.now();
        slave.datagramCount++;
      }
    }
  }

  processProcessData(datagram) {
    try {
      const pdos = this.parsePDOData(datagram.data);
      this.emit('pdo:received', {
        datagram,
        pdos,
        timestamp: Date.now()
      });

      pdos.forEach(pdo => {
        const key = `${datagram.slaveAddress}-${pdo.index}`;
        this.processDataObjects.set(key, {
          slaveAddress: datagram.slaveAddress,
          index: pdo.index,
          data: pdo.data,
          timestamp: Date.now(),
          rawValue: pdo.rawValue
        });
      });
    } catch (error) {
      this.emit('pdo:error', { datagram, error });
    }
  }

  parsePDOData(data) {
    const pdos = [];
    let offset = 0;

    while (offset < data.length) {
      if (offset + 4 <= data.length) {
        const index = data.readUInt16LE(offset);
        const subindex = data.readUInt8(offset + 2);
        const length = data.readUInt8(offset + 3);
        const valueData = data.slice(offset + 4, offset + 4 + length);

        let rawValue;
        if (length === 1) rawValue = data.readInt8(offset + 4);
        else if (length === 2) rawValue = data.readInt16LE(offset + 4);
        else if (length === 4) rawValue = data.readInt32LE(offset + 4);
        else rawValue = valueData;

        pdos.push({
          index,
          subindex,
          length,
          data: valueData,
          rawValue
        });

        offset += 4 + length;
      } else {
        break;
      }
    }

    return pdos;
  }

  buildFrame(destinationMac, sourceMac, datagrams) {
    const ethHeader = Buffer.alloc(14);
    this.stringToMac(destinationMac).copy(ethHeader, 0);
    this.stringToMac(sourceMac).copy(ethHeader, 6);
    ethHeader.writeUInt16BE(ETHERCAT_ETHERTYPE, 12);

    const datagramBuffers = datagrams.map((d, i) => {
      const modifiedDatagram = {
        ...d,
        next: i < datagrams.length - 1 ? 1 : 0
      };
      return this.buildDatagram(modifiedDatagram);
    });
    const totalLength = datagramBuffers.reduce((sum, buf) => sum + buf.length, 0);
    
    const ecHeader = Buffer.alloc(2);
    const header = totalLength & 0x07FF;
    ecHeader.writeUInt16LE(header, 0);

    const fullFrame = Buffer.concat([ethHeader, ecHeader, ...datagramBuffers]);
    return fullFrame;
  }

  buildDatagram(datagram) {
    const header = Buffer.alloc(12);
    header.writeUInt8(datagram.command, 0);
    header.writeUInt8(datagram.index, 1);
    header.writeUInt16LE(datagram.slaveAddress, 2);
    header.writeUInt16LE(datagram.address, 4);
    
    const lengthFlags = (datagram.data.length & 0x07FF) |
                       ((datagram.r || 0) << 11) |
                       ((datagram.m || 0) << 12) |
                       ((datagram.c || 0) << 13) |
                       ((datagram.next || 0) << 14);
    header.writeUInt16LE(lengthFlags, 6);
    header.writeUInt16LE(datagram.irq || 0, 10);

    const data = datagram.data || Buffer.alloc(0);
    const wkc = Buffer.alloc(2);
    wkc.writeUInt16LE(datagram.wkc || 0, 0);

    return Buffer.concat([header, data, wkc]);
  }

  buildLRWDatagram(slaveAddress, address, data) {
    return {
      command: ETHERCAT_COMMANDS.LRW,
      index: 0,
      slaveAddress,
      address,
      data: Buffer.isBuffer(data) ? data : Buffer.from(data),
      r: 0,
      m: 0,
      c: 0,
      next: 0,
      irq: 0,
      wkc: 0
    };
  }

  buildProcessDataFrame(destinationMac, sourceMac, slaveAddress, processData) {
    const datagrams = [];
    
    for (const pd of processData) {
      const dataBuffer = this.buildPDOData(pd);
      datagrams.push(this.buildLRWDatagram(slaveAddress, pd.address || 0x0000, dataBuffer));
    }

    return this.buildFrame(destinationMac, sourceMac, datagrams);
  }

  buildPDOData(pdo) {
    const buffer = Buffer.alloc(4 + pdo.data.length);
    buffer.writeUInt16LE(pdo.index, 0);
    buffer.writeUInt8(pdo.subindex, 2);
    buffer.writeUInt8(pdo.data.length, 3);
    pdo.data.copy(buffer, 4);
    return buffer;
  }

  interpretCoE(datagram) {
    if (datagram.data.length < 2) return null;

    const index = datagram.data.readUInt16LE(0);
    const subindex = datagram.data.readUInt8(2);
    const data = datagram.data.slice(3);

    return {
      index: `0x${index.toString(16).toUpperCase().padStart(4, '0')}`,
      subindex,
      data,
      value: this.interpretCoEValue(index, subindex, data)
    };
  }

  interpretCoEValue(index, subindex, data) {
    const key = `0x${index.toString(16).toUpperCase().padStart(4, '0')}`;
    const object = this.coeObjects.get(key);

    if (data.length === 1) return data.readUInt8(0);
    if (data.length === 2) return data.readInt16LE(0);
    if (data.length === 4) return data.readInt32LE(0);
    if (data.length === 8) return Number(data.readBigInt64LE(0));
    
    return data;
  }

  registerCoEObject(index, name, type, units = '') {
    this.coeObjects.set(index, {
      index,
      name,
      type,
      units
    });
  }

  getSlaveInfo(slaveAddress) {
    return this.knownSlaves.get(slaveAddress) || null;
  }

  getAllSlaves() {
    return Array.from(this.knownSlaves.values());
  }

  getProcessData(slaveAddress, index) {
    const key = `${slaveAddress}-${index}`;
    return this.processDataObjects.get(key) || null;
  }

  getAllProcessData() {
    return Array.from(this.processDataObjects.values());
  }

  macToString(buffer) {
    return Array.from(buffer)
      .map(byte => byte.toString(16).padStart(2, '0').toUpperCase())
      .join(':');
  }

  stringToMac(macString) {
    const bytes = macString.split(':').map(hex => parseInt(hex, 16));
    return Buffer.from(bytes);
  }

  getStats() {
    const latencies = this.stats.latency;
    const avgLatency = latencies.length > 0 
      ? latencies.reduce((a, b) => a + b, 0) / latencies.length 
      : 0;

    return {
      parserId: this.parserId,
      frames: {
        total: this.stats.totalFrames,
        parsed: this.stats.parsedFrames,
        errors: this.stats.errorFrames,
        bytesProcessed: this.stats.bytesProcessed,
        errorRate: this.stats.totalFrames > 0 
          ? (this.stats.errorFrames / this.stats.totalFrames * 100).toFixed(4) 
          : 0
      },
      datagrams: {
        total: this.stats.datagramCount,
        perFrameAvg: this.stats.parsedFrames > 0 
          ? (this.stats.datagramCount / this.stats.parsedFrames).toFixed(2) 
          : 0
      },
      performance: {
        avgParseLatency: avgLatency.toFixed(4),
        unit: 'ms'
      },
      knownSlaves: this.knownSlaves.size,
      processDataObjects: this.processDataObjects.size
    };
  }

  reset() {
    this.stats = {
      totalFrames: 0,
      parsedFrames: 0,
      errorFrames: 0,
      bytesProcessed: 0,
      datagramCount: 0,
      latency: []
    };
    this.knownSlaves.clear();
    this.processDataObjects.clear();
  }
}

module.exports = {
  EtherCATParser,
  ETHERCAT_ETHERTYPE,
  ETHERCAT_COMMANDS,
  ETHERCAT_COMMAND_NAMES
};
