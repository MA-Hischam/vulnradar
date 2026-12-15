export const config = {
  port: Number(process.env.PORT ?? 3001),
  databaseUrl: process.env.DATABASE_URL ?? 'postgresql://vulnradar:vulnradar@localhost:5432/vulnradar',
  jwtSecret: process.env.JWT_SECRET ?? 'change-me-jwt',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN ?? '8h',
  vulnUrl: process.env.VULN_URL ?? 'http://localhost:8000',
  internalToken: process.env.INTERNAL_TOKEN ?? 'change-me-internal',
  refreshIntervalMin: Number(process.env.REFRESH_INTERVAL_MIN ?? 30),
};
