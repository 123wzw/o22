const crypto = require('crypto');
const CryptoJS = require('crypto-js');
const { v4: uuidv4 } = require('uuid');
const EventEmitter = require('eventemitter3');

const ENCRYPTION_ALGORITHMS = {
  AES_256_GCM: 'aes-256-gcm',
  AES_256_CBC: 'aes-256-cbc',
  CHACHA20_POLY1305: 'chacha20-poly1305'
};

const KEY_DERIVATION = {
  PBKDF2: 'pbkdf2',
  HKDF: 'hkdf'
};

const HASH_ALGORITHMS = {
  SHA_256: 'sha256',
  SHA_512: 'sha512',
  SHA3_256: 'sha3-256'
};

class DataEncryption extends EventEmitter {
  constructor(options = {}) {
    super();
    
    this.encryptionId = options.encryptionId || `enc-${uuidv4().slice(0, 8)}`;
    this.defaultAlgorithm = options.defaultAlgorithm || ENCRYPTION_ALGORITHMS.AES_256_GCM;
    this.keyRotationInterval = options.keyRotationInterval || 86400000;
    this.ivLength = options.ivLength || 12;
    this.saltLength = options.saltLength || 16;
    this.tagLength = options.tagLength || 16;
    
    this.keyStore = new Map();
    this.keyMetadata = new Map();
    this.sessionKeys = new Map();
    
    this.rootKey = options.rootKey || crypto.randomBytes(32);
    this.logger = options.logger || console;
    
    this.stats = {
      totalEncryptions: 0,
      totalDecryptions: 0,
      failedDecryptions: 0,
      keyRotations: 0,
      activeSessions: 0
    };
    
    this.initializeKeyStore();
    this.startKeyRotation();
  }

  initializeKeyStore() {
    const defaultKey = this.generateKey();
    this.storeKey('default', defaultKey, {
      algorithm: this.defaultAlgorithm,
      purpose: ['encryption', 'decryption'],
      priority: 1
    });
  }

  generateKey(length = 32) {
    return crypto.randomBytes(length);
  }

  deriveKey(password, salt, iterations = 100000, keyLength = 32) {
    return crypto.pbkdf2Sync(
      password,
      salt,
      iterations,
      keyLength,
      HASH_ALGORITHMS.SHA_512
    );
  }

  deriveKeyHKDF(ikm, salt = null, info = '', keyLength = 32) {
    const hkdf = crypto.createHkdf(
      HASH_ALGORITHMS.SHA_256,
      ikm,
      salt || crypto.randomBytes(32),
      info
    );
    return hkdf.derive(keyLength);
  }

  storeKey(keyId, key, metadata = {}) {
    this.keyStore.set(keyId, key);
    this.keyMetadata.set(keyId, {
      keyId,
      createdAt: Date.now(),
      lastUsed: null,
      usageCount: 0,
      rotationCount: 0,
      algorithm: metadata.algorithm || this.defaultAlgorithm,
      purpose: metadata.purpose || ['encryption', 'decryption'],
      status: 'active',
      priority: metadata.priority || 1,
      ...metadata
    });
    
    this.emit('key:stored', { keyId, metadata: this.keyMetadata.get(keyId) });
    return keyId;
  }

  getKey(keyId = 'default') {
    let key = this.keyStore.get(keyId);
    let metadata = this.keyMetadata.get(keyId);
    
    if (!key && keyId.startsWith('session-')) {
      const session = this.sessionKeys.get(keyId);
      if (session) {
        key = session.key;
        metadata = {
          keyId,
          createdAt: session.createdAt,
          lastUsed: Date.now(),
          usageCount: 1,
          algorithm: ENCRYPTION_ALGORITHMS.AES_256_GCM,
          purpose: ['encryption', 'decryption'],
          status: 'active',
          priority: 1
        };
      }
    }
    
    if (!key) {
      throw new Error(`Key not found: ${keyId}`);
    }
    
    if (metadata && this.keyMetadata.get(keyId)) {
      metadata.lastUsed = Date.now();
      metadata.usageCount++;
    }
    
    return key;
  }

  getKeyMetadata(keyId) {
    return this.keyMetadata.get(keyId);
  }

  rotateKey(keyId = 'default') {
    const oldKey = this.keyStore.get(keyId);
    if (!oldKey) {
      throw new Error(`Key not found: ${keyId}`);
    }
    
    const newKey = this.generateKey();
    const oldMetadata = this.keyMetadata.get(keyId);
    
    this.keyStore.set(`${keyId}-backup-${Date.now()}`, oldKey);
    this.keyStore.set(keyId, newKey);
    
    if (oldMetadata) {
      this.keyMetadata.set(`${keyId}-backup-${Date.now()}`, {
        ...oldMetadata,
        status: 'deprecated',
        replacedAt: Date.now()
      });
      
      oldMetadata.createdAt = Date.now();
      oldMetadata.lastUsed = null;
      oldMetadata.usageCount = 0;
      oldMetadata.status = 'active';
      oldMetadata.rotationCount = (oldMetadata.rotationCount || 0) + 1;
    }
    
    this.stats.keyRotations++;
    this.emit('key:rotated', { keyId, rotatedAt: Date.now() });
    
    return true;
  }

  revokeKey(keyId) {
    const metadata = this.keyMetadata.get(keyId);
    if (metadata) {
      metadata.status = 'revoked';
      metadata.revokedAt = Date.now();
      this.emit('key:revoked', { keyId });
      return true;
    }
    return false;
  }

  encrypt(data, options = {}) {
    const {
      keyId = 'default',
      algorithm = this.defaultAlgorithm,
      additionalData = null,
      associatedData = null
    } = options;
    
    this.stats.totalEncryptions++;
    
    try {
      const key = this.getKey(keyId);
      const iv = crypto.randomBytes(this.ivLength);
      const aad = additionalData || associatedData || Buffer.alloc(0);
      
      let ciphertext, tag;
      
      if (algorithm === ENCRYPTION_ALGORITHMS.AES_256_GCM || 
          algorithm === ENCRYPTION_ALGORITHMS.CHACHA20_POLY1305) {
        const cipher = crypto.createCipheriv(algorithm, key, iv, {
          authTagLength: this.tagLength
        });
        
        if (aad.length > 0) {
          cipher.setAAD(aad);
        }
        
        const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
        ciphertext = Buffer.concat([cipher.update(buffer), cipher.final()]);
        tag = cipher.getAuthTag();
      } else if (algorithm === ENCRYPTION_ALGORITHMS.AES_256_CBC) {
        const cipher = crypto.createCipheriv(algorithm, key, iv);
        const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
        ciphertext = Buffer.concat([cipher.update(buffer), cipher.final()]);
        tag = null;
      } else {
        throw new Error(`Unsupported algorithm: ${algorithm}`);
      }
      
      const result = {
        success: true,
        ciphertext: ciphertext.toString('base64'),
        iv: iv.toString('base64'),
        tag: tag ? tag.toString('base64') : null,
        algorithm,
        keyId,
        aad: aad.length > 0 ? aad.toString('base64') : null,
        encryptedAt: Date.now()
      };
      
      this.emit('data:encrypted', { keyId, algorithm, size: ciphertext.length });
      return result;
    } catch (error) {
      this.emit('encryption:failed', { error: error.message, keyId });
      return {
        success: false,
        error: error.message
      };
    }
  }

  decrypt(encryptedData, options = {}) {
    const {
      keyId = encryptedData.keyId || 'default',
      algorithm = encryptedData.algorithm || this.defaultAlgorithm,
      additionalData = null,
      associatedData = null
    } = options;
    
    this.stats.totalDecryptions++;
    
    try {
      const key = this.getKey(keyId);
      const iv = Buffer.from(encryptedData.iv, 'base64');
      const ciphertext = Buffer.from(encryptedData.ciphertext, 'base64');
      const tag = encryptedData.tag ? Buffer.from(encryptedData.tag, 'base64') : null;
      const aad = additionalData || associatedData || 
        (encryptedData.aad ? Buffer.from(encryptedData.aad, 'base64') : Buffer.alloc(0));
      
      let plaintext;
      
      if (algorithm === ENCRYPTION_ALGORITHMS.AES_256_GCM || 
          algorithm === ENCRYPTION_ALGORITHMS.CHACHA20_POLY1305) {
        if (!tag) {
          throw new Error('Authentication tag required for GCM/Poly1305');
        }
        
        const decipher = crypto.createDecipheriv(algorithm, key, iv, {
          authTagLength: this.tagLength
        });
        
        if (aad.length > 0) {
          decipher.setAAD(aad);
        }
        
        decipher.setAuthTag(tag);
        plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      } else if (algorithm === ENCRYPTION_ALGORITHMS.AES_256_CBC) {
        const decipher = crypto.createDecipheriv(algorithm, key, iv);
        plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      } else {
        throw new Error(`Unsupported algorithm: ${algorithm}`);
      }
      
      this.emit('data:decrypted', { keyId, algorithm, size: plaintext.length });
      
      return {
        success: true,
        plaintext,
        decryptedAt: Date.now()
      };
    } catch (error) {
      this.stats.failedDecryptions++;
      this.emit('decryption:failed', { error: error.message, keyId });
      return {
        success: false,
        error: error.message,
        reason: 'decryption_failed'
      };
    }
  }

  sign(data) {
    return this.generateSignature(data, this.getSigningKey());
  }

  getSigningKey() {
    if (!this.signingKey) {
      const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048
      });
      this.signingKey = privateKey;
      this.verificationKey = publicKey;
    }
    return this.signingKey;
  }

  getVerificationKey() {
    if (!this.verificationKey) {
      this.getSigningKey();
    }
    return this.verificationKey;
  }

  encryptString(plaintext, options = {}) {
    const result = this.encrypt(Buffer.from(plaintext, 'utf8'), options);
    return JSON.stringify(result);
  }

  decryptString(encryptedString, options = {}) {
    const encryptedData = typeof encryptedString === 'string' 
      ? JSON.parse(encryptedString) 
      : encryptedString;
    const result = this.decrypt(encryptedData, options);
    if (result.success) {
      return result.plaintext.toString('utf8');
    }
    throw new Error(result.error);
  }

  createSessionKey(sessionId, deviceId) {
    const keyId = `session-${sessionId}`;
    const sessionKey = this.generateKey();
    const salt = crypto.randomBytes(this.saltLength);
    
    this.sessionKeys.set(keyId, {
      sessionId,
      deviceId,
      key: sessionKey,
      salt,
      createdAt: Date.now(),
      lastUsed: Date.now(),
      expiresAt: Date.now() + 3600000
    });
    
    this.stats.activeSessions = this.sessionKeys.size;
    this.emit('session:created', { keyId, sessionId, deviceId });
    
    return {
      keyId,
      sessionId,
      key: sessionKey.toString('base64'),
      salt: salt.toString('base64'),
      expiresAt: Date.now() + 3600000
    };
  }

  encryptWithSession(sessionId, data) {
    const session = this.sessionKeys.get(sessionId);
    if (!session) {
      throw new Error(`Session not found: ${sessionId}`);
    }
    
    if (session.expiresAt < Date.now()) {
      this.sessionKeys.delete(sessionId);
      this.stats.activeSessions = this.sessionKeys.size;
      throw new Error('Session expired');
    }
    
    session.lastUsed = Date.now();
    
    const iv = crypto.randomBytes(this.ivLength);
    const cipher = crypto.createCipheriv(
      ENCRYPTION_ALGORITHMS.AES_256_GCM,
      session.key,
      iv,
      { authTagLength: this.tagLength }
    );
    
    const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const ciphertext = Buffer.concat([cipher.update(buffer), cipher.final()]);
    const tag = cipher.getAuthTag();
    
    return {
      ciphertext: ciphertext.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      sessionId,
      encryptedAt: Date.now()
    };
  }

  decryptWithSession(sessionId, encryptedData) {
    const session = this.sessionKeys.get(sessionId);
    if (!session) {
      throw new Error(`Session not found: ${sessionId}`);
    }
    
    if (session.expiresAt < Date.now()) {
      this.sessionKeys.delete(sessionId);
      this.stats.activeSessions = this.sessionKeys.size;
      throw new Error('Session expired');
    }
    
    session.lastUsed = Date.now();
    
    try {
      const iv = Buffer.from(encryptedData.iv, 'base64');
      const ciphertext = Buffer.from(encryptedData.ciphertext, 'base64');
      const tag = Buffer.from(encryptedData.tag, 'base64');
      
      const decipher = crypto.createDecipheriv(
        ENCRYPTION_ALGORITHMS.AES_256_GCM,
        session.key,
        iv,
        { authTagLength: this.tagLength }
      );
      
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      
      return {
        success: true,
        plaintext
      };
    } catch (error) {
      return {
        success: false,
        error: error.message
      };
    }
  }

  hash(data, algorithm = HASH_ALGORITHMS.SHA_256) {
    const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
    return crypto.createHash(algorithm).update(buffer).digest('hex');
  }

  hmac(data, key, algorithm = HASH_ALGORITHMS.SHA_256) {
    const keyBuffer = Buffer.isBuffer(key) ? key : Buffer.from(key);
    const dataBuffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
    return crypto.createHmac(algorithm, keyBuffer).update(dataBuffer).digest('hex');
  }

  generateSignature(data, privateKey) {
    const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
    return crypto.sign('sha256', buffer, privateKey).toString('hex');
  }

  verifySignature(data, signature, publicKey = null) {
    const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
    try {
      const key = publicKey || this.getVerificationKey();
      return crypto.verify('sha256', buffer, key, Buffer.from(signature, 'hex'));
    } catch {
      return false;
    }
  }

  generateSecureRandom(length = 32) {
    return crypto.randomBytes(length).toString('hex');
  }

  startKeyRotation() {
    setInterval(() => {
      const now = Date.now();
      for (const [keyId, metadata] of this.keyMetadata) {
        if (metadata.status === 'active' && 
            metadata.autoRotate !== false &&
            now - metadata.createdAt > this.keyRotationInterval) {
          try {
            this.rotateKey(keyId);
          } catch (error) {
            this.logger.warn(`Key rotation failed for ${keyId}: ${error.message}`);
          }
        }
      }
      
      for (const [sessionId, session] of this.sessionKeys) {
        if (session.expiresAt < now) {
          this.sessionKeys.delete(sessionId);
        }
      }
      this.stats.activeSessions = this.sessionKeys.size;
    }, 3600000);
  }

  getStats() {
    return {
      ...this.stats,
      storedKeys: this.keyStore.size,
      activeKeys: Array.from(this.keyMetadata.values()).filter(m => m.status === 'active').length,
      activeSessions: this.sessionKeys.size
    };
  }

  shutdown() {
    this.removeAllListeners();
    this.logger.info(`Data Encryption ${this.encryptionId} shutdown`);
  }
}

module.exports = {
  DataEncryption,
  ENCRYPTION_ALGORITHMS,
  KEY_DERIVATION,
  HASH_ALGORITHMS
};
