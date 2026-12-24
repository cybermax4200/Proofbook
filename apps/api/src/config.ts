import { S3StorageOptions } from './records/storage.js';

try {
  process.loadEnvFile?.();
} catch {
  // .env file is optional
}

export interface AppConfig {
  port: number;
  host: string;
  databaseUrl?: string;
  jwtSecret: string;
  corsOrigins?: string[];
  storageProvider?: 'memory' | 'fs' | 'encrypted-fs' | 's3';
  storageDir?: string;
  storageEncryptionKey?: string;
  s3?: S3StorageOptions;
}

export function loadConfig(): AppConfig {
  const s3Endpoint = process.env.S3_ENDPOINT || process.env.OBJECT_STORE_ENDPOINT;
  const s3Bucket = process.env.S3_BUCKET || process.env.OBJECT_STORE_BUCKET;
  const s3AccessKeyId = process.env.S3_ACCESS_KEY_ID || process.env.OBJECT_STORE_ACCESS_KEY;
  const s3SecretAccessKey = process.env.S3_SECRET_ACCESS_KEY || process.env.OBJECT_STORE_SECRET_KEY;

  const s3: S3StorageOptions | undefined =
    s3Endpoint && s3Bucket && s3AccessKeyId && s3SecretAccessKey
      ? {
          endpoint: s3Endpoint,
          bucket: s3Bucket,
          region: process.env.S3_REGION || process.env.OBJECT_STORE_REGION || 'us-east-1',
          accessKeyId: s3AccessKeyId,
          secretAccessKey: s3SecretAccessKey,
          forcePathStyle: process.env.S3_FORCE_PATH_STYLE !== 'false',
        }
      : undefined;

  const jwtSecret = process.env.JWT_SECRET || process.env.SESSION_SECRET;
  if (!jwtSecret && process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET or SESSION_SECRET must be configured in production');
  }

  const corsOrigins = process.env.CORS_ORIGINS
    ? process.env.CORS_ORIGINS.split(',')
        .map((o) => o.trim())
        .filter(Boolean)
    : undefined;

  return {
    port: parseInt(process.env.PORT || process.env.API_PORT || '3001', 10),
    host: process.env.HOST || '0.0.0.0',
    databaseUrl: process.env.DATABASE_URL,
    jwtSecret: jwtSecret || 'proofbook-dev-secret-key-change-in-production-2026',
    corsOrigins,
    storageProvider: process.env.STORAGE_PROVIDER as AppConfig['storageProvider'],
    storageDir: process.env.STORAGE_DIR,
    storageEncryptionKey: process.env.STORAGE_ENCRYPTION_KEY,
    s3,
  };
}
