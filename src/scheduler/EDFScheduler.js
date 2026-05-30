const EventEmitter = require('eventemitter3');
const { v4: uuidv4 } = require('uuid');

class EDFScheduler extends EventEmitter {
  constructor(options = {}) {
    super();
    this.schedulerId = options.schedulerId || 'edf-scheduler-001';
    this.readyQueue = [];
    this.runningTask = null;
    this.taskHistory = [];
    this.maxHistorySize = options.maxHistorySize || 10000;
    this.preemptionEnabled = options.preemptionEnabled || true;
    this.schedulingInterval = options.schedulingInterval || 100;
    this.isRunning = false;
    this.stats = {
      totalTasks: 0,
      completedTasks: 0,
      preemptedTasks: 0,
      missedDeadlines: 0,
      totalWaitTime: 0,
      totalExecutionTime: 0,
      latency: [],
      contextSwitches: 0
    };
    this.priorityLevels = {
      URGENCY_CRITICAL: 0,
      URGENCY_HIGH: 1,
      URGENCY_MEDIUM: 2,
      URGENCY_LOW: 3
    };
    this.logger = options.logger || console;
  }

  submitTask(task) {
    const taskId = task.taskId || uuidv4();
    const now = Date.now();

    const scheduledTask = {
      taskId,
      name: task.name || `task-${taskId}`,
      priority: task.priority ?? this.priorityLevels.URGENCY_MEDIUM,
      deadline: task.deadline || (now + 1000),
      arrivalTime: now,
      executionTime: task.executionTime || 10,
      remainingTime: task.executionTime || 10,
      payload: task.payload,
      callback: task.callback,
      startTime: null,
      endTime: null,
      status: 'PENDING',
      absoluteDeadline: task.absoluteDeadline || (now + (task.relativeDeadline || 1000)),
      laxity: 0
    };

    scheduledTask.laxity = this.calculateLaxity(scheduledTask);

    this.stats.totalTasks++;
    this.readyQueue.push(scheduledTask);
    this.sortReadyQueue();

    this.emit('task:submitted', scheduledTask);
    this.logger.debug(`Task submitted: ${taskId}, deadline: ${scheduledTask.absoluteDeadline}`);

    if (!this.isRunning) {
      this.start();
    }

    return scheduledTask;
  }

  calculateLaxity(task) {
    const now = Date.now();
    return task.absoluteDeadline - now - task.remainingTime;
  }

  sortReadyQueue() {
    this.readyQueue.sort((a, b) => {
      if (a.priority !== b.priority) {
        return a.priority - b.priority;
      }
      if (a.absoluteDeadline !== b.absoluteDeadline) {
        return a.absoluteDeadline - b.absoluteDeadline;
      }
      return a.laxity - b.laxity;
    });
  }

  start() {
    if (this.isRunning) return;
    this.isRunning = true;
    this.logger.info('EDF Scheduler started');
    this.schedule();
  }

  stop() {
    this.isRunning = false;
    this.logger.info('EDF Scheduler stopped');
  }

  schedule() {
    if (!this.isRunning) return;

    this.sortReadyQueue();
    this.updateLaxity();

    const nextTask = this.readyQueue[0];

    if (nextTask) {
      if (this.preemptionEnabled && this.runningTask) {
        if (this.shouldPreempt(this.runningTask, nextTask)) {
          this.preemptTask(nextTask);
        }
      }

      if (!this.runningTask) {
        this.executeNextTask();
      }
    }

    this.checkDeadlines();

    setTimeout(() => this.schedule(), this.schedulingInterval);
  }

  shouldPreempt(currentTask, newTask) {
    if (newTask.priority < currentTask.priority) {
      return true;
    }
    if (newTask.priority === currentTask.priority && 
        newTask.absoluteDeadline < currentTask.absoluteDeadline) {
      return true;
    }
    return false;
  }

  preemptTask(preemptingTask) {
    if (this.runningTask) {
      this.runningTask.status = 'PREEMPTED';
      this.runningTask.remainingTime -= (Date.now() - this.runningTask.startTime);
      this.runningTask.preemptedCount = (this.runningTask.preemptedCount || 0) + 1;
      this.readyQueue.push(this.runningTask);
      this.stats.preemptedTasks++;
      this.stats.contextSwitches++;

      this.emit('task:preempted', this.runningTask);
      this.logger.debug(`Task preempted: ${this.runningTask.taskId}`);
    }

    this.runningTask = null;
  }

  executeNextTask() {
    if (this.readyQueue.length === 0) {
      this.runningTask = null;
      return;
    }

    const task = this.readyQueue.shift();
    task.startTime = Date.now();
    task.status = 'RUNNING';
    this.runningTask = task;

    const waitTime = task.startTime - task.arrivalTime;
    this.stats.totalWaitTime += waitTime;

    this.emit('task:started', task);
    this.logger.debug(`Task started: ${task.taskId}`);

    setTimeout(() => {
      this.completeTask(task);
    }, task.executionTime);
  }

  completeTask(task) {
    const now = Date.now();
    task.endTime = now;
    task.status = 'COMPLETED';

    const executionTime = now - task.startTime;
    this.stats.totalExecutionTime += executionTime;
    this.stats.completedTasks++;

    const latency = now - task.arrivalTime;
    this.stats.latency.push(latency);

    if (now > task.absoluteDeadline) {
      this.stats.missedDeadlines++;
      this.emit('task:missed-deadline', task);
      this.logger.warn(`Task missed deadline: ${task.taskId}, delay: ${now - task.absoluteDeadline}ms`);
    }

    this.addToHistory(task);
    this.runningTask = null;

    if (task.callback) {
      try {
        task.callback(null, { task, latency });
      } catch (err) {
        this.emit('task:callback-error', { task, error: err });
      }
    }

    this.emit('task:completed', { task, latency });
    this.logger.debug(`Task completed: ${task.taskId}, latency: ${latency}ms`);

    this.executeNextTask();
  }

  updateLaxity() {
    const now = Date.now();
    this.readyQueue.forEach(task => {
      task.laxity = task.absoluteDeadline - now - task.remainingTime;
    });
  }

  checkDeadlines() {
    const now = Date.now();
    const tasksToRemove = [];

    this.readyQueue.forEach((task, index) => {
      if (now > task.absoluteDeadline) {
        task.status = 'MISSED_DEADLINE';
        this.stats.missedDeadlines++;
        tasksToRemove.push(index);
        this.emit('task:missed-deadline', task);
        this.logger.warn(`Task in queue missed deadline: ${task.taskId}`);
        this.addToHistory(task);
      }
    });

    for (let i = tasksToRemove.length - 1; i >= 0; i--) {
      this.readyQueue.splice(tasksToRemove[i], 1);
    }
  }

  addToHistory(task) {
    this.taskHistory.push({
      taskId: task.taskId,
      name: task.name,
      priority: task.priority,
      arrivalTime: task.arrivalTime,
      startTime: task.startTime,
      endTime: task.endTime,
      deadline: task.absoluteDeadline,
      status: task.status,
      latency: task.endTime ? task.endTime - task.arrivalTime : null
    });

    if (this.taskHistory.length > this.maxHistorySize) {
      this.taskHistory.shift();
    }
  }

  getStats() {
    const latencies = this.stats.latency;
    const avgLatency = latencies.length > 0 
      ? latencies.reduce((a, b) => a + b, 0) / latencies.length 
      : 0;
    const p99Latency = latencies.length > 0 ? this.percentile(latencies, 99) : 0;
    const p99999Latency = latencies.length > 0 ? this.percentile(latencies, 99.999) : 0;

    const deadlineMissRate = this.stats.totalTasks > 0 
      ? (this.stats.missedDeadlines / this.stats.totalTasks * 100).toFixed(4) 
      : 0;

    const avgWaitTime = this.stats.totalTasks > 0 
      ? this.stats.totalWaitTime / this.stats.totalTasks 
      : 0;

    return {
      schedulerId: this.schedulerId,
      isRunning: this.isRunning,
      tasks: {
        total: this.stats.totalTasks,
        completed: this.stats.completedTasks,
        preempted: this.stats.preemptedTasks,
        missedDeadlines: this.stats.missedDeadlines,
        deadlineMissRate: `${deadlineMissRate}%`,
        inQueue: this.readyQueue.length,
        running: this.runningTask ? 1 : 0
      },
      performance: {
        avgLatency: avgLatency.toFixed(4),
        p99Latency: p99Latency.toFixed(4),
        p99999Latency: p99999Latency.toFixed(4),
        avgWaitTime: avgWaitTime.toFixed(4),
        contextSwitches: this.stats.contextSwitches,
        unit: 'ms'
      },
      preemptionEnabled: this.preemptionEnabled,
      schedulingInterval: this.schedulingInterval
    };
  }

  getQueueSnapshot() {
    return this.readyQueue.slice(0, 50).map(task => ({
      taskId: task.taskId,
      name: task.name,
      priority: task.priority,
      deadline: task.absoluteDeadline,
      remainingTime: task.remainingTime,
      laxity: task.laxity,
      waitTime: Date.now() - task.arrivalTime
    }));
  }

  clear() {
    this.readyQueue = [];
    this.runningTask = null;
    this.stats = {
      totalTasks: 0,
      completedTasks: 0,
      preemptedTasks: 0,
      missedDeadlines: 0,
      totalWaitTime: 0,
      totalExecutionTime: 0,
      latency: [],
      contextSwitches: 0
    };
    this.emit('scheduler:cleared');
  }

  percentile(arr, p) {
    if (arr.length === 0) return 0;
    const sorted = [...arr].sort((a, b) => a - b);
    const index = Math.ceil((p / 100) * sorted.length) - 1;
    return sorted[Math.min(index, sorted.length - 1)];
  }
}

class PriorityTask {
  static createUrgentTask(payload, callback) {
    return {
      name: 'urgent-task',
      priority: 0,
      relativeDeadline: 100,
      executionTime: 5,
      payload,
      callback
    };
  }

  static createHighPriorityTask(payload, callback) {
    return {
      name: 'high-priority-task',
      priority: 1,
      relativeDeadline: 500,
      executionTime: 10,
      payload,
      callback
    };
  }

  static createMediumPriorityTask(payload, callback) {
    return {
      name: 'medium-priority-task',
      priority: 2,
      relativeDeadline: 1000,
      executionTime: 20,
      payload,
      callback
    };
  }

  static createLowPriorityTask(payload, callback) {
    return {
      name: 'low-priority-task',
      priority: 3,
      relativeDeadline: 5000,
      executionTime: 50,
      payload,
      callback
    };
  }

  static createPacketProcessingTask(packet, qosProfile, callback) {
    const priorityMap = {
      urllc: 0,
      embb: 2,
      mmtc: 3
    };

    const deadlineMap = {
      urllc: 1,
      embb: 10,
      mmtc: 100
    };

    return {
      name: `packet-${packet.packetId || 'unknown'}`,
      priority: priorityMap[qosProfile] ?? 2,
      relativeDeadline: deadlineMap[qosProfile] ?? 10,
      executionTime: 0.1,
      payload: { packet, qosProfile },
      callback
    };
  }
}

module.exports = { EDFScheduler, PriorityTask };
