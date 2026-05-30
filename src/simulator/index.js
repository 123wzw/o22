const io = require('socket.io-client');
const { v4: uuidv4 } = require('uuid');

class IndustrialSensor {
  constructor(sensorConfig) {
    this.sensorId = sensorConfig.sensorId || uuidv4();
    this.type = sensorConfig.type || 'temperature';
    this.location = sensorConfig.location || 'factory-001';
    this.interval = sensorConfig.interval || 100;
    this.qosProfile = sensorConfig.qosProfile || 'urllc';
    this.connected = false;
    this.dataCount = 0;
    this.intervalId = null;
    this.socket = null;
    this.stats = {
      packetsSent: 0,
      packetsLost: 0,
      avgLatency: 0,
      latencyHistory: []
    };
  }

  generateSensorData() {
    const data = {
      sensorId: this.sensorId,
      type: this.type,
      location: this.location,
      timestamp: Date.now(),
      sequence: this.dataCount++
    };

    switch (this.type) {
      case 'temperature':
        data.value = 20 + Math.random() * 30;
        data.unit = '°C';
        data.threshold = 50;
        break;
      case 'pressure':
        data.value = 100 + Math.random() * 50;
        data.unit = 'kPa';
        data.threshold = 150;
        break;
      case 'vibration':
        data.value = Math.random() * 10;
        data.unit = 'mm/s';
        data.threshold = 5;
        break;
      case 'humidity':
        data.value = 30 + Math.random() * 40;
        data.unit = '%';
        data.threshold = 70;
        break;
      case 'current':
        data.value = 5 + Math.random() * 15;
        data.unit = 'A';
        data.threshold = 20;
        break;
      case 'voltage':
        data.value = 220 + Math.random() * 20;
        data.unit = 'V';
        data.threshold = 240;
        break;
      case 'flow':
        data.value = 100 + Math.random() * 100;
        data.unit = 'L/min';
        data.threshold = 180;
        break;
      case 'position':
        data.value = Math.random() * 360;
        data.unit = 'degrees';
        break;
      case 'force':
        data.value = Math.random() * 1000;
        data.unit = 'N';
        data.threshold = 800;
        break;
      case 'torque':
        data.value = Math.random() * 500;
        data.unit = 'Nm';
        data.threshold = 400;
        break;
      default:
        data.value = Math.random();
        data.unit = 'count';
    }

    if (data.threshold && data.value > data.threshold) {
      data.alert = true;
      data.alertLevel = data.value > data.threshold * 1.2 ? 'CRITICAL' : 'WARNING';
    }

    return data;
  }

  connect(mecServerUrl) {
    return new Promise((resolve, reject) => {
      this.socket = io(mecServerUrl, {
        transports: ['websocket'],
        reconnection: true,
        reconnectionDelay: 1000,
        reconnectionDelayMax: 5000
      });

      this.socket.on('connect', () => {
        this.connected = true;
        this.socket.emit('sensor:register', {
          sensorId: this.sensorId,
          type: this.type,
          location: this.location,
          qosProfile: this.qosProfile
        });
      });

      this.socket.on('sensor:registered', (result) => {
        if (result.success) {
          this.startSending();
          resolve(result);
        } else {
          reject(new Error('Registration failed'));
        }
      });

      this.socket.on('connect_error', (error) => {
        this.connected = false;
        reject(error);
      });

      this.socket.on('disconnect', () => {
        this.connected = false;
        this.stopSending();
      });
    });
  }

  startSending() {
    if (this.intervalId) return;
    
    this.intervalId = setInterval(() => {
      if (!this.connected) return;

      const data = this.generateSensorData();
      const startTime = process.hrtime.bigint();

      this.socket.emit('sensor:data', data);
      this.stats.packetsSent++;

      const latency = Number(process.hrtime.bigint() - startTime) / 1000000;
      this.stats.latencyHistory.push(latency);
      if (this.stats.latencyHistory.length > 100) {
        this.stats.latencyHistory.shift();
      }
      this.stats.avgLatency = this.stats.latencyHistory.reduce((a, b) => a + b, 0) / this.stats.latencyHistory.length;
    }, this.interval);
  }

  stopSending() {
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.intervalId = null;
    }
  }

  disconnect() {
    this.stopSending();
    if (this.socket) {
      this.socket.disconnect();
      this.socket = null;
    }
    this.connected = false;
  }

  getStats() {
    return {
      sensorId: this.sensorId,
      type: this.type,
      connected: this.connected,
      packetsSent: this.stats.packetsSent,
      packetsLost: this.stats.packetsLost,
      avgLatency: this.stats.avgLatency.toFixed(4),
      dataCount: this.dataCount
    };
  }
}

class SensorSimulator {
  constructor(options = {}) {
    this.mecServerUrl = options.mecServerUrl || 'http://localhost:3000';
    this.sensorCount = options.sensorCount || 1000;
    this.sensors = [];
    this.sensorTypes = [
      'temperature', 'pressure', 'vibration', 'humidity',
      'current', 'voltage', 'flow', 'position', 'force', 'torque'
    ];
    this.locations = [
      'factory-001/line-a', 'factory-001/line-b', 'factory-001/line-c',
      'factory-002/assembly', 'factory-002/packaging',
      'warehouse-a/conveyor', 'warehouse-a/storage',
      'plant-utility/boiler', 'plant-utility/compressor',
      'robot-arm-01', 'robot-arm-02', 'cnc-machine-01'
    ];
    this.isRunning = false;
  }

  generateSensorConfig(index) {
    const typeIndex = index % this.sensorTypes.length;
    const locationIndex = Math.floor(Math.random() * this.locations.length);
    
    return {
      sensorId: `sensor-${String(index).padStart(4, '0')}`,
      type: this.sensorTypes[typeIndex],
      location: this.locations[locationIndex],
      interval: 50 + Math.random() * 200,
      qosProfile: Math.random() > 0.3 ? 'urllc' : 'regular'
    };
  }

  async start() {
    console.log(`Starting sensor simulator with ${this.sensorCount} sensors...`);
    console.log(`Connecting to MEC Server: ${this.mecServerUrl}`);

    this.isRunning = true;
    const batchSize = 50;
    const delayBetweenBatches = 500;

    for (let i = 0; i < this.sensorCount; i += batchSize) {
      if (!this.isRunning) break;

      const batch = [];
      for (let j = i; j < Math.min(i + batchSize, this.sensorCount); j++) {
        const config = this.generateSensorConfig(j);
        const sensor = new IndustrialSensor(config);
        this.sensors.push(sensor);
        batch.push(sensor.connect(this.mecServerUrl).catch(err => {
          console.warn(`Sensor ${sensor.sensorId} connection failed:`, err.message);
        }));
      }

      await Promise.all(batch);
      console.log(`Connected ${Math.min(i + batchSize, this.sensorCount)}/${this.sensorCount} sensors`);
      
      if (i + batchSize < this.sensorCount) {
        await new Promise(resolve => setTimeout(resolve, delayBetweenBatches));
      }
    }

    console.log(`All ${this.sensors.filter(s => s.connected).length} sensors connected and sending data`);
    this.startStatsReporting();
  }

  stop() {
    this.isRunning = false;
    console.log('Stopping sensor simulator...');
    this.sensors.forEach(sensor => sensor.disconnect());
    console.log('All sensors disconnected');
  }

  startStatsReporting() {
    setInterval(() => {
      if (!this.isRunning) return;
      
      const stats = this.getStats();
      console.log('\n=== Sensor Simulator Stats ===');
      console.log(`Total Sensors: ${stats.totalSensors}`);
      console.log(`Connected: ${stats.connectedSensors} (${stats.connectionRate.toFixed(1)}%)`);
      console.log(`Total Packets Sent: ${stats.totalPacketsSent.toLocaleString()}`);
      console.log(`Average Latency: ${stats.avgLatency} ms`);
      console.log(`Packets/sec: ${stats.packetsPerSecond.toFixed(0)}`);
      console.log('==============================\n');
    }, 5000);
  }

  getStats() {
    const connectedSensors = this.sensors.filter(s => s.connected);
    const totalPackets = this.sensors.reduce((sum, s) => sum + s.stats.packetsSent, 0);
    const avgLatency = this.sensors.reduce((sum, s) => sum + s.stats.avgLatency, 0) / this.sensors.length;
    
    return {
      totalSensors: this.sensors.length,
      connectedSensors: connectedSensors.length,
      connectionRate: (connectedSensors.length / this.sensors.length) * 100,
      totalPacketsSent: totalPackets,
      avgLatency: avgLatency.toFixed(4),
      packetsPerSecond: totalPackets / 10,
      byType: this.getStatsByType()
    };
  }

  getStatsByType() {
    const typeStats = {};
    this.sensors.forEach(sensor => {
      if (!typeStats[sensor.type]) {
        typeStats[sensor.type] = {
          count: 0,
          connected: 0,
          packetsSent: 0
        };
      }
      typeStats[sensor.type].count++;
      if (sensor.connected) typeStats[sensor.type].connected++;
      typeStats[sensor.type].packetsSent += sensor.stats.packetsSent;
    });
    return typeStats;
  }
}

if (require.main === module) {
  const simulator = new SensorSimulator({
    mecServerUrl: process.env.MEC_SERVER || 'http://localhost:3000',
    sensorCount: parseInt(process.env.SENSOR_COUNT) || 1000
  });

  simulator.start().catch(err => {
    console.error('Simulator failed to start:', err);
    process.exit(1);
  });

  process.on('SIGINT', () => {
    console.log('\nReceived SIGINT, shutting down...');
    simulator.stop();
    process.exit(0);
  });
}

module.exports = { IndustrialSensor, SensorSimulator };
