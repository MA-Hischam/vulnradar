// Risk score 0-100 = CVSS x 7 + asset criticality (1-5) x 6.
// Anything in the CISA KEV catalogue (known to be exploited) is always "critical".
export function riskScore(cvss, criticality) {
  const base = cvss ?? 5.0; // unknown CVSS: assume medium
  return Math.min(100, Math.round(base * 7 + criticality * 6));
}

export function priority(score, inKev) {
  if (inKev || score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  return 'low';
}

export const PRIORITY_ORDER = `CASE f.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END`;
