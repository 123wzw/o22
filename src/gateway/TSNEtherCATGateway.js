const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');
const { EtherCATParser, ETHERCAT_ETHERTYPE, ETHERCAT_COMMANDS } = require('../protocols/ethercat/EtherCATParser');

const GATEWAY_MODE = {
  TRANSPARENT: 'transparent',
  TRANSLATION: 'translation',
  TUNNELING: 'tunneling'
};

const PCP_TO_ETHERCAT_PRIORITY = {
  0: { class: 'BE', cycleTime: 1000 },
  1: { class: 'BK', cycleTime: 500 },
  2: { class: 'EE', cycleTime: 250 },
  3: { class: 'CA', cycleTime: 125 },
  4: { class: 'VI', cycleTime: 62.5 },
  5: { class: 'VO', cycleTime: 31.25 },
  6: { class: 'IC', cycleTime: 15.625 },
  7: { class: 'NC', cycleTime: 7.8125 }
};

const ETHERCAT_TO_PCP_PRIORITY = {
  7.8125: 7,
  15.625: 6,
  31.25: 5,
  62.5: 4,
  125: 3,
  250: 2,
  500: 1,
  1000: 0
};

class TSNEtherCATGateway extends EventEmitter {
  constructor(options = {}) {
    super();
    this.gatewayId = options.gatewayId || 'tsn-ethercat-gw-001';
    this.mode = options.mode || GATEWAY_MODE.TRANSPARENT;
    this.tsnDomain = options.tsnDomain || 'tsn-domain-001';
    this.ethercatDomain = options.ethercatDomain || 'ethercat-domain-001';
    
    this.ethercatParser = new EtherCATParser({ 
      parserId: `${this.gatewayId}-parser`,
      logger: options.logger 
    });
    
    this.tsnInterface = options.tsnInterface || {
      mac: 'AA:BB:CC:DD:EE:01',
      ip: '10.0.2.1',
      vlanId: 100
    };
    
    this.ethercatInterface = options.ethercatInterface || {
      mac: 'AA:BB:CC:DD:EE:02',
      ip: '192.168.1.1'
    };
    
    this.addressTranslationTable = new Map();
    this.streamMapping = new Map();
    this.timeSynchronization = {
      tsnTime: 0,
      ethercatTime: 0,
      offset: 0,
      lastSync: 0
    };
    
    this.stats = {
      totalFrames: 0,
      tsnToEthercat: 0,
      ethercatToTsn: 0,
      translatedFrames: 0,
      tunneledFrames: 0,
      droppedFrames: 0,
      translationErrors: 0,
      latency: []
    };
    
    this.syncInterval = options.syncInterval || 1000;
    this.isRunning = false;
    this.syncTimer = null;
    this.logger = options.logger || console;
    
    this.setupDefaultMappings();
  }

  setupDefaultMappings() {
    this.streamMapping.set('ethercat-process-data', {
      streamId: 'stream-ethercat-pd',
      vlanId: 100,
      pcp: 5,
      cycleTime: 125,
      bandwidth: 100000000
    });
    
    this.streamMapping.set('ethercat-coe', {
      streamId: 'stream-ethercat-coe',
      vlanId: 100,
      pcp: 3,
      cycleTime: 1000,
      bandwidth: 10000000
    });
  }

  start() {
    if (this.isRunning) return;
    
    this.isRunning = true;
    this.logger.info(`TSN-EtherCAT Gateway ${this.gatewayId} started in ${this.mode} mode`);
    
    this.syncTimer = setInterval(() => {
      this.synchronizeTime();
    }, this.syncInterval);
    
    this.ethercatParser.on('frame:parsed', (frame) => {
      this.handleEtherCATFrame(frame);
    });

    this.ethercatParser.on('frame:error', (error) => {
      this.stats.droppedFrames++;
      this.emit('gateway:error', error);
    });
    
    this.emit('gateway:started', {
      gatewayId: this.gatewayId,
      mode: this.mode
    });
    
    return this;
  }

  stop() {
    this.isRunning = false;
    
    if (this.syncTimer) {
      clearInterval(this.syncTimer);
      this.syncTimer = null;
    }
    
    this.logger.info(`TSN-EtherCAT Gateway ${this.gatewayId} stopped`);
    this.emit('gateway:stopped');
    
    return this;
  }

  handleEtherCATFrame(frame) {
    this.emit('gateway:frame-received', frame);
    this.logger.debug(`EtherCAT frame received from ${frame.sourceMac}`);
  }

  synchronizeTime() {
    const now = Date.now();
    this.timeSynchronization.tsnTime = now;
    this.timeSynchronization.ethercatTime = now + this.timeSynchronization.offset;
    this.timeSynchronization.lastSync = now;
    
    this.emit('time:synced', this.timeSynchronization);
  }

  setTimeOffset(offset) {
    this.timeSynchronization.offset = offset;
    this.logger.debug(`Time offset updated: ${offset}μs`);
  }

  registerAddressMapping(ethercatAddress, tsnAddress) {
    this.addressTranslationTable.set(ethercatAddress, {
      ethercatAddress,
      tsnAddress,
      createdAt: Date.now(),
      lastUsed: null
    });
  }

  registerStreamMapping(ethercatType, streamConfig) {
    this.streamMapping.set(ethercatType, streamConfig);
  }

  fromTSN(tsnFrame) {
    const startTime = process.hrtime.bigint();
    this.stats.totalFrames++;
    this.stats.tsnToEthercat++;

    try {
      let ethercatFrame;
      
      switch (this.mode) {
        case GATEWAY_MODE.TRANSPARENT:
          ethercatFrame = this.translateTSNtoEtherCAT(tsnFrame);
          break;
        case GATEWAY_MODE.TRANSLATION:
          ethercatFrame = this.translateTSNtoEtherCATFull(tsnFrame);
          break;
        case GATEWAY_MODE.TUNNELING:
          ethercatFrame = this.tunnelTSNtoEtherCAT(tsnFrame);
          break;
        default:
          throw new Error(`Unknown gateway mode: ${this.mode}`);
      }

      if (ethercatFrame) {
        this.stats.translatedFrames++;
        const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
        this.stats.latency.push(latency);
        if (this.stats.latency.length > 10000) {
          this.stats.latency.shift();
        }
        
        this.emit('tsn:to:ethercat', { tsnFrame, ethercatFrame, latency });
      }

      return ethercatFrame;
    } catch (error) {
      this.stats.translationErrors++;
      this.stats.droppedFrames++;
      this.logger.warn(`TSN to EtherCAT translation failed: ${error.message}`);
      this.emit('translation:error', { direction: 'tsn-to-ethercat', error });
      return null;
    }
  }

  fromEtherCAT(ethercatFrame) {
    const startTime = process.hrtime.bigint();
    this.stats.totalFrames++;
    this.stats.ethercatToTsn++;

    try {
      const parsedFrame = Buffer.isBuffer(ethercatFrame) 
        ? this.ethercatParser.parseFrame(ethercatFrame)
        : ethercatFrame;

      if (!parsedFrame) {
        throw new Error('Invalid EtherCAT frame');
      }

      let tsnFrame;
      
      switch (this.mode) {
        case GATEWAY_MODE.TRANSPARENT:
          tsnFrame = this.translateEtherCATtoTSN(parsedFrame);
          break;
        case GATEWAY_MODE.TRANSLATION:
          tsnFrame = this.translateEtherCATtoTSNFull(parsedFrame);
          break;
        case GATEWAY_MODE.TUNNELING:
          tsnFrame = this.tunnelEtherCATtoTSN(parsedFrame);
          break;
        default:
          throw new Error(`Unknown gateway mode: ${this.mode}`);
      }

      if (tsnFrame) {
        this.stats.translatedFrames++;
        const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
        this.stats.latency.push(latency);
        if (this.stats.latency.length > 10000) {
          this.stats.latency.shift();
        }
        
        this.emit('ethercat:to:tsn', { ethercatFrame: parsedFrame, tsnFrame, latency });
      }

      return tsnFrame;
    } catch (error) {
      this.stats.translationErrors++;
      this.stats.droppedFrames++;
      this.logger.warn(`EtherCAT to TSN translation failed: ${error.message}`);
      this.emit('translation:error', { direction: 'ethercat-to-tsn', error });
      return null;
    }
  }

  translateTSNtoEtherCAT(tsnFrame) {
    const pcp = tsnFrame.pcp ?? 0;
    const priorityMapping = PCP_TO_ETHERCAT_PRIORITY[pcp] || PCP_TO_ETHERCAT_PRIORITY[0];
    
    const destinationMac = this.translateTsnMacToEthercat(tsnFrame.destinationMac);
    const sourceMac = this.ethercatInterface.mac;
    
    const datagrams = tsnFrame.payload && tsnFrame.payload.datagrams 
      ? tsnFrame.payload.datagrams 
      : this.convertPayloadToDatagrams(tsnFrame.payload);

    return this.ethercatParser.buildFrame(
      destinationMac,
      sourceMac,
      datagrams
    );
  }

  translateEtherCATtoTSN(ethercatFrame) {
    const isProcessData = ethercatFrame.ethercat.datagrams.some(
      d => d.command === ETHERCAT_COMMANDS.LRW
    );
    
    const streamType = isProcessData ? 'ethercat-process-data' : 'ethercat-coe';
    const streamConfig = this.streamMapping.get(streamType) || this.streamMapping.get('ethercat-process-data');
    
    const cycleTime = this.detectCycleTime(ethercatFrame);
    const pcp = ETHERCAT_TO_PCP_PRIORITY[cycleTime] || streamConfig.pcp;

    const tsnFrame = {
      frameId: uuidv4(),
      gatewayId: this.gatewayId,
      timestamp: Date.now(),
      sourceMac: this.tsnInterface.mac,
      destinationMac: this.translateEthercatMacToTsn(ethercatFrame.sourceMac),
      sourceIp: this.tsnInterface.ip,
      destinationIp: this.translateEthercatAddressToTsn(ethercatFrame.ethercat.datagrams[0]?.slaveAddress),
      vlanId: streamConfig.vlanId,
      pcp,
      dei: 0,
      etherType: 0x88A4,
      streamId: streamConfig.streamId,
      cycleTime,
      payload: {
        type: 'ethercat',
        streamType,
        originalFrame: ethercatFrame,
        datagrams: ethercatFrame.ethercat.datagrams,
        pdoData: this.extractPdoData(ethercatFrame)
      },
      payloadSize: ethercatFrame.frameLength,
      qfi: this.mapPcpToQfi(pcp),
      isEtherCAT: true
    };

    return tsnFrame;
  }

  translateTSNtoEtherCATFull(tsnFrame) {
    const processData = [];
    
    if (tsnFrame.payload && tsnFrame.payload.pdoData) {
      for (const pdo of tsnFrame.payload.pdoData) {
        processData.push({
          index: pdo.index,
          subindex: pdo.subindex,
          address: pdo.address || 0x0000,
          data: Buffer.isBuffer(pdo.data) ? pdo.data : Buffer.from(pdo.data)
        });
      }
    }

    const slaveAddress = tsnFrame.payload?.slaveAddress || 0x0001;
    
    return this.ethercatParser.buildProcessDataFrame(
      this.translateTsnMacToEthercat(tsnFrame.destinationMac),
      this.ethercatInterface.mac,
      slaveAddress,
      processData
    );
  }

  translateEtherCATtoTSNFull(ethercatFrame) {
    const pdoData = [];
    const processDataValues = [];
    
    for (const datagram of ethercatFrame.ethercat.datagrams) {
      if (datagram.command === ETHERCAT_COMMANDS.LRW) {
        const pdos = this.ethercatParser.parsePDOData(datagram.data);
        pdoData.push(...pdos);
        
        for (const pdo of pdos) {
          processDataValues.push({
            slaveAddress: datagram.slaveAddress,
            index: pdo.index,
            subindex: pdo.subindex,
            value: pdo.rawValue,
            hexValue: `0x${pdo.index.toString(16).toUpperCase().padStart(4, '0')}:${pdo.subindex.toString(16).toUpperCase().padStart(2, '0')}`,
            data: pdo.data
          });
        }
      }
    }

    const isProcessData = ethercatFrame.ethercat.datagrams.some(
      d => d.command === ETHERCAT_COMMANDS.LRW
    );
    
    const streamType = isProcessData ? 'ethercat-process-data' : 'ethercat-coe';
    const streamConfig = this.streamMapping.get(streamType);
    const cycleTime = this.detectCycleTime(ethercatFrame);
    const pcp = ETHERCAT_TO_PCP_PRIORITY[cycleTime] || streamConfig.pcp;

    return {
      frameId: uuidv4(),
      gatewayId: this.gatewayId,
      timestamp: Date.now(),
      sourceMac: this.tsnInterface.mac,
      destinationMac: '01:00:5E:00:00:01',
      sourceIp: this.tsnInterface.ip,
      destinationIp: this.translateEthercatAddressToTsn(ethercatFrame.ethercat.datagrams[0]?.slaveAddress),
      vlanId: streamConfig.vlanId,
      pcp,
      dei: 0,
      etherType: 0x8100,
      streamId: streamConfig.streamId,
      cycleTime,
      qfi: this.mapPcpToQfi(pcp),
      isEtherCAT: true,
      streamType,
      slaveAddresses: [...new Set(ethercatFrame.ethercat.datagrams.map(d => d.slaveAddress))],
      commands: ethercatFrame.ethercat.datagrams.map(d => d.commandName),
      pdoData: processDataValues,
      payloadSize: ethercatFrame.frameLength,
      ethercatHeader: {
        datagramCount: ethercatFrame.ethercat.datagramCount,
        length: ethercatFrame.ethercat.length
      },
      originalEtherCATFrame: ethercatFrame
    };
  }

  tunnelTSNtoEtherCAT(tsnFrame) {
    return Buffer.isBuffer(tsnFrame.originalFrame) 
      ? tsnFrame.originalFrame 
      : this.ethercatParser.buildFrame(
          tsnFrame.destinationMac,
          this.ethercatInterface.mac,
          tsnFrame.payload?.datagrams || []
        );
  }

  tunnelEtherCATtoTSN(ethercatFrame) {
    return {
      frameId: uuidv4(),
      gatewayId: this.gatewayId,
      timestamp: Date.now(),
      type: 'tunneled',
      tunnelProtocol: 'EtherCAT',
      vlanId: this.tsnInterface.vlanId,
      pcp: 5,
      payload: Buffer.isBuffer(ethercatFrame) ? ethercatFrame : ethercatFrame.rawFrame,
      payloadSize: Buffer.isBuffer(ethercatFrame) ? ethercatFrame.length : ethercatFrame.frameLength,
      isTunneled: true
    };
  }

  translateTsnMacToEthercat(tsnMac) {
    const mapping = this.addressTranslationTable.get(tsnMac);
    if (mapping) {
      mapping.lastUsed = Date.now();
      return mapping.ethercatAddress;
    }
    return tsnMac;
  }

  translateEthercatMacToTsn(ethercatMac) {
    for (const [ethercatAddr, mapping] of this.addressTranslationTable) {
      if (mapping.ethercatAddress === ethercatMac) {
        mapping.lastUsed = Date.now();
        return mapping.tsnAddress;
      }
    }
    return ethercatMac;
  }

  translateEthercatAddressToTsn(slaveAddress) {
    if (slaveAddress === undefined) return null;
    const key = `slave-${slaveAddress}`;
    const mapping = this.addressTranslationTable.get(key);
    if (mapping) {
      mapping.lastUsed = Date.now();
      return mapping.tsnAddress;
    }
    return `10.0.2.${slaveAddress}`;
  }

  convertPayloadToDatagrams(payload) {
    if (!payload) return [];
    
    return [{
      command: ETHERCAT_COMMANDS.LRW,
      index: 0,
      slaveAddress: payload.slaveAddress || 0x0001,
      address: payload.address || 0x0000,
      data: Buffer.isBuffer(payload) ? payload : Buffer.from(JSON.stringify(payload)),
      r: 0,
      m: 0,
      c: 0,
      next: 0,
      irq: 0,
      wkc: 0
    }];
  }

  extractPdoData(ethercatFrame) {
    const pdoData = [];
    
    for (const datagram of ethercatFrame.ethercat.datagrams) {
      if (datagram.command === ETHERCAT_COMMANDS.LRW) {
        const pdos = this.ethercatParser.parsePDOData(datagram.data);
        for (const pdo of pdos) {
          pdoData.push({
            slaveAddress: datagram.slaveAddress,
            index: pdo.index,
            subindex: pdo.subindex,
            value: pdo.rawValue,
            length: pdo.length
          });
        }
      }
    }
    
    return pdoData;
  }

  detectCycleTime(ethercatFrame) {
    const frameLength = ethercatFrame.frameLength || 0;
    if (frameLength < 100) return 125;
    if (frameLength < 200) return 250;
    return 500;
  }

  mapPcpToQfi(pcp) {
    const qfiMap = {
      0: 9, 1: 8, 2: 7, 3: 6, 4: 5, 5: 4, 6: 3, 7: 2
    };
    return qfiMap[pcp] || 9;
  }

  getKnownSlaves() {
    return this.ethercatParser.getAllSlaves();
  }

  getProcessData() {
    return this.ethercatParser.getAllProcessData();
  }

  getStats() {
    const latencies = this.stats.latency;
    const avgLatency = latencies.length > 0 
      ? latencies.reduce((a, b) => a + b, 0) / latencies.length 
      : 0;
    const p99Latency = latencies.length > 0 ? this.percentile(latencies, 99) : 0;

    return {
      gatewayId: this.gatewayId,
      mode: this.mode,
      isRunning: this.isRunning,
      interfaces: {
        tsn: this.tsnInterface,
        ethercat: this.ethercatInterface
      },
      frames: {
        total: this.stats.totalFrames,
        tsnToEthercat: this.stats.tsnToEthercat,
        ethercatToTsn: this.stats.ethercatToTsn,
        translated: this.stats.translatedFrames,
        tunneled: this.stats.tunneledFrames,
        dropped: this.stats.droppedFrames,
        translationErrors: this.stats.translationErrors,
        translationRate: this.stats.totalFrames > 0 
          ? ((this.stats.translatedFrames + this.stats.tunneledFrames) / this.stats.totalFrames * 100).toFixed(3) 
          : 0
      },
      performance: {
        avgLatency: avgLatency.toFixed(4),
        p99Latency: p99Latency.toFixed(4),
        unit: 'ms'
      },
      timeSync: {
        ...this.timeSynchronization,
        synchronized: Date.now() - this.timeSynchronization.lastSync < this.syncInterval * 2
      },
      addressMappings: this.addressTranslationTable.size,
      streamMappings: this.streamMapping.size,
      knownSlaves: this.ethercatParser.getAllSlaves().length
    };
  }

  percentile(arr, p) {
    if (arr.length === 0) return 0;
    const sorted = [...arr].sort((a, b) => a - b);
    const index = Math.ceil((p / 100) * sorted.length) - 1;
    return sorted[Math.min(index, sorted.length - 1)];
  }

  reset() {
    this.stats = {
      totalFrames: 0,
      tsnToEthercat: 0,
      ethercatToTsn: 0,
      translatedFrames: 0,
      tunneledFrames: 0,
      droppedFrames: 0,
      translationErrors: 0,
      latency: []
    };
    this.addressTranslationTable.clear();
    this.ethercatParser.reset();
    this.setupDefaultMappings();
  }
}

module.exports = {
  TSNEtherCATGateway,
  GATEWAY_MODE,
  PCP_TO_ETHERCAT_PRIORITY,
  ETHERCAT_TO_PCP_PRIORITY
};
