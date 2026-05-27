import type { AttackType } from '../types'

export interface BuiltInPlaybook {
  id: string
  attack_type: AttackType
  name: string
  category: string
  detection_steps: string[]
  containment_steps: string[]
  eradication_steps: string[]
  recovery_steps: string[]
}

export const ATTACK_TYPE_WEIGHTS: Record<AttackType, number> = {
  ransomware: 5,
  sql_injection: 5,
  api_breach: 4,
  malware: 4,
  insider_threat: 4,
  mitm: 3,
  bec: 3,
  phishing: 3,
  ddos: 3,
  dos: 2,
  brute_force: 2,
  rogue_ap: 2,
  resource_exhaustion: 2,
}

export const ATTACK_TYPE_LABELS: Record<AttackType, string> = {
  phishing: 'Phishing',
  bec: 'Business Email Compromise (BEC)',
  malware: 'Malware',
  ransomware: 'Ransomware',
  resource_exhaustion: 'Resource Exhaustion',
  dos: 'Denial of Service (DoS)',
  ddos: 'Distributed Denial of Service (DDoS)',
  mitm: 'Man-in-the-Middle (MitM)',
  brute_force: 'Brute Force',
  rogue_ap: 'Rogue Access Point',
  sql_injection: 'SQL Injection',
  api_breach: 'API Breach',
  insider_threat: 'Insider Threat',
}

export const ATTACK_CATEGORIES: Record<string, AttackType[]> = {
  'Phishing & Social Engineering': ['phishing', 'bec'],
  'Malicious Software': ['malware', 'ransomware', 'resource_exhaustion'],
  'Network & Access Attacks': ['dos', 'ddos', 'mitm', 'brute_force', 'rogue_ap'],
  'Application & Data Attacks': ['sql_injection', 'api_breach', 'insider_threat'],
}

export const BUILT_IN_PLAYBOOKS: BuiltInPlaybook[] = [
  {
    id: 'builtin-phishing',
    attack_type: 'phishing',
    name: 'Phishing Response Playbook',
    category: 'Phishing & Social Engineering',
    detection_steps: [
      'Analyze email headers: verify SPF, DKIM, and DMARC alignment',
      'Check the sender domain against known threat intelligence feeds',
      'Submit suspicious URLs to a URL sandboxing service (VirusTotal, URLScan.io)',
      'Review mail gateway logs for similar messages sent to other users',
      'Identify all recipients of the phishing email',
    ],
    containment_steps: [
      'Purge the phishing email from all affected user inboxes immediately',
      'Block the sending domain and IP at the email gateway',
      'Disable any user accounts that clicked malicious links or submitted credentials',
      'Isolate compromised endpoints from the network if malware was delivered',
      'Revoke active sessions for compromised accounts',
    ],
    eradication_steps: [
      'Force password resets for all users who interacted with the phishing email',
      'Enable or verify Multi-Factor Authentication (MFA) on affected accounts',
      'Scan endpoints for malware or persistence mechanisms',
      'Review and revoke any OAuth tokens or third-party app authorizations granted',
    ],
    recovery_steps: [
      'Conduct targeted user awareness training for affected employees',
      'Update email filter rules to catch similar patterns',
      'Add the sender domain/IP to threat intelligence blocklists',
      'Monitor accounts for 30 days for anomalous activity',
      'Document the attack vector and update the security playbook',
    ],
  },
  {
    id: 'builtin-bec',
    attack_type: 'bec',
    name: 'Business Email Compromise (BEC) Response Playbook',
    category: 'Phishing & Social Engineering',
    detection_steps: [
      'Review email header "Reply-To" address for discrepancies from the "From" address',
      'Check for lookalike domain registrations impersonating your organization',
      'Audit recent wire transfer or payment requests for unusual patterns',
      'Review mail gateway logs for email forwarding rules created by attackers',
      'Cross-reference login activity for executive accounts with known locations',
    ],
    containment_steps: [
      'Immediately suspend the compromised executive or employee account',
      'Block any malicious lookalike domains at DNS and email gateway levels',
      'Halt pending financial transactions requested via the compromised channel',
      'Remove attacker-created email forwarding rules from the mailbox',
      'Alert financial institutions to flag or reverse unauthorized transfers',
    ],
    eradication_steps: [
      'Force complete credential reset for all affected accounts',
      'Enforce MFA across all executive and finance team accounts',
      'Audit and revoke all OAuth grants and active sessions',
      'Remove any malicious inbox rules or forwarding configurations',
    ],
    recovery_steps: [
      'Implement dual-approval workflows for all wire transfers above threshold',
      'Train finance and executive assistants on BEC recognition',
      'File an FBI IC3 report if financial loss occurred',
      'Engage legal counsel and cyber insurance provider',
      'Monitor accounts for continued suspicious activity for 90 days',
    ],
  },
  {
    id: 'builtin-malware',
    attack_type: 'malware',
    name: 'Malware Response Playbook',
    category: 'Malicious Software',
    detection_steps: [
      'Review Endpoint Detection & Response (EDR) alerts for malware indicators',
      'Monitor for unusual CPU, RAM, or disk I/O spikes on endpoints',
      'Check network traffic for connections to known C2 (command and control) servers',
      'Scan for newly created scheduled tasks, services, or startup entries',
      'Review file system for recently modified executables or scripts',
    ],
    containment_steps: [
      'Immediately isolate the infected workstation or VM from the network',
      'Disable network access at the switch port or via firewall rules',
      'Preserve memory dump and disk image for forensic analysis',
      'Identify the initial infection vector (email, USB, download)',
      'Notify affected users and management of the containment action',
    ],
    eradication_steps: [
      'Wipe and re-image the infected system from a known-good baseline',
      'Restore data from the last clean verified backup',
      'Remove malware artifacts: scheduled tasks, registry keys, dropped files',
      'Patch the vulnerability exploited for initial access',
      'Update EDR signatures and threat intelligence feeds',
    ],
    recovery_steps: [
      'Verify system integrity with EDR scan before reconnecting to production VLAN',
      'Monitor the recovered system closely for 72 hours post-restoration',
      'Update antivirus and EDR definitions across all endpoints',
      'Conduct a lessons-learned review and document the incident',
      'Review and strengthen endpoint security policies',
    ],
  },
  {
    id: 'builtin-ransomware',
    attack_type: 'ransomware',
    name: 'Ransomware Response Playbook',
    category: 'Malicious Software',
    detection_steps: [
      'Monitor EDR alerts for mass file encryption or renaming activity',
      'Check for ransom note files (*.txt, *.html) in directories',
      'Review network traffic for large outbound data transfers (exfiltration)',
      'Monitor for shadow copy deletion commands (vssadmin, wmic)',
      'Identify the ransomware strain via file extension or ransom note analysis',
    ],
    containment_steps: [
      'Immediately disconnect all infected systems from the network (unplug or VLAN isolate)',
      'Disable network shares to prevent lateral spread',
      'Shut down backup systems to protect clean backup copies',
      'Preserve encrypted files and ransom notes for law enforcement',
      'Engage your cyber incident response team and legal counsel immediately',
    ],
    eradication_steps: [
      'Do NOT pay the ransom without consulting legal and law enforcement',
      'Identify and remove all ransomware persistence mechanisms',
      'Wipe and re-image all infected systems from pre-infection backups',
      'Patch the initial access vulnerability (RDP, phishing, unpatched software)',
      'Reset all credentials that may have been compromised',
    ],
    recovery_steps: [
      'Restore data from the most recent clean backup, verifying integrity first',
      'Bring systems online in a staged manner with enhanced monitoring',
      'Report to CISA, FBI, and relevant sector authorities',
      'File cyber insurance claim if applicable',
      'Conduct a full post-incident review and update DR/BC plans',
    ],
  },
  {
    id: 'builtin-resource-exhaustion',
    attack_type: 'resource_exhaustion',
    name: 'Resource Exhaustion Response Playbook',
    category: 'Malicious Software',
    detection_steps: [
      'Monitor for sustained CPU/RAM/disk I/O spikes above normal thresholds',
      'Check for unauthorized cryptocurrency mining processes',
      'Review running processes for unknown or unsigned executables',
      'Audit scheduled tasks and cron jobs for recently added entries',
      'Check network usage for unusual outbound traffic patterns',
    ],
    containment_steps: [
      'Terminate malicious processes consuming excessive resources',
      'Isolate the affected system from the network if cryptominer is confirmed',
      'Remove unauthorized scheduled tasks or persistence mechanisms',
      'Rate-limit or throttle suspicious processes at the OS level',
    ],
    eradication_steps: [
      'Identify and remove the dropped miner executable and all related files',
      'Patch the vulnerability used to deploy the malicious payload',
      'Remove persistence (startup entries, scheduled tasks, cron jobs)',
      'Rotate any credentials that may have been accessed on the system',
    ],
    recovery_steps: [
      'Verify system is clean with full EDR scan before returning to service',
      'Implement resource monitoring alerts for future early detection',
      'Harden the system against the initial attack vector',
      'Document findings and update threat detection rules',
    ],
  },
  {
    id: 'builtin-dos',
    attack_type: 'dos',
    name: 'Denial of Service (DoS) Response Playbook',
    category: 'Network & Access Attacks',
    detection_steps: [
      'Monitor network traffic for unusual volume or request rates from a single source',
      'Review web/application server logs for repeated requests from one IP',
      'Check firewall and IDS/IPS alerts for traffic anomalies',
      'Correlate application error rates with traffic spikes',
    ],
    containment_steps: [
      'Block the attacking IP address at the firewall or edge router',
      'Implement rate limiting on affected services or endpoints',
      'Enable DDoS scrubbing or CDN-level protection if available',
      'Temporarily restrict access to targeted resources if necessary',
    ],
    eradication_steps: [
      'Close unnecessary open ports and services exposed to the internet',
      'Implement connection limits and request rate thresholds',
      'Update firewall rules to prevent similar attacks',
      'Harden the targeted service against resource exhaustion',
    ],
    recovery_steps: [
      'Verify service stability before fully reopening traffic',
      'Monitor traffic patterns for continued attack attempts',
      'Review and update network security policies',
      'Document the attack timeline and containment actions',
    ],
  },
  {
    id: 'builtin-ddos',
    attack_type: 'ddos',
    name: 'Distributed Denial of Service (DDoS) Response Playbook',
    category: 'Network & Access Attacks',
    detection_steps: [
      'Monitor for abnormal traffic volume from multiple distributed source IPs',
      'Review network flow data for volumetric or protocol-based anomalies',
      'Check CDN and load balancer logs for request floods',
      'Identify the attack type: volumetric, protocol, or application layer',
    ],
    containment_steps: [
      'Activate DDoS mitigation service (Cloudflare, AWS Shield, Akamai) immediately',
      'Implement upstream filtering with your ISP or transit provider',
      'Enable geo-blocking if attack originates from specific regions',
      'Increase server and network capacity via auto-scaling where possible',
    ],
    eradication_steps: [
      'Coordinate with ISP to filter attack traffic at peering points',
      'Update WAF rules to block application-layer attack patterns',
      'Implement CAPTCHA or challenge-response for suspicious traffic',
      'Update IP reputation blocklists across all edge devices',
    ],
    recovery_steps: [
      'Gradually restore normal traffic with continued monitoring',
      'Conduct post-attack analysis to identify traffic signatures',
      'Review and test DDoS response runbooks',
      'Evaluate and improve DDoS protection coverage',
    ],
  },
  {
    id: 'builtin-mitm',
    attack_type: 'mitm',
    name: 'Man-in-the-Middle (MitM) Attack Response Playbook',
    category: 'Network & Access Attacks',
    detection_steps: [
      'Review SSL/TLS certificate validity warnings in browser and application logs',
      'Monitor for ARP spoofing or unexpected ARP table changes on the network',
      'Check for unauthorized proxy servers or rogue network devices',
      'Review DNS records for unexpected changes (DNS poisoning)',
      'Audit network topology for unexpected devices intercepting traffic',
    ],
    containment_steps: [
      'Remove or isolate the rogue device performing interception',
      'Force HTTPS and enforce HSTS headers on all web services',
      'Revoke and reissue any potentially compromised TLS certificates',
      'Notify users whose traffic may have been intercepted',
    ],
    eradication_steps: [
      'Implement certificate pinning for sensitive applications',
      'Enable 802.1X port authentication to prevent rogue device connections',
      'Deploy network monitoring tools to detect ARP spoofing',
      'Enforce DNS over HTTPS (DoH) or DNSSEC to prevent DNS poisoning',
    ],
    recovery_steps: [
      'Rotate credentials for any sessions that may have been intercepted',
      'Verify the integrity of all network devices and firmware',
      'Conduct a network security audit for remaining vulnerabilities',
      'Train users to verify certificate warnings before proceeding',
    ],
  },
  {
    id: 'builtin-brute-force',
    attack_type: 'brute_force',
    name: 'Brute Force Attack Response Playbook',
    category: 'Network & Access Attacks',
    detection_steps: [
      'Review authentication logs for high volumes of failed login attempts',
      'Monitor for credential stuffing patterns from multiple IPs',
      'Check for account lockouts triggered in rapid succession',
      'Review VPN, RDP, SSH, and web application login logs',
    ],
    containment_steps: [
      'Implement IP-based rate limiting and blocking on login endpoints',
      'Temporarily lock accounts exceeding failed login thresholds',
      'Block attacking IP ranges at the firewall',
      'Disable RDP/SSH access from the public internet if not required',
    ],
    eradication_steps: [
      'Enforce account lockout policies (e.g., 5 attempts before lockout)',
      'Require MFA on all accounts, especially privileged ones',
      'Implement CAPTCHA on public-facing authentication forms',
      'Close unnecessary exposed authentication services (RDP, Telnet)',
    ],
    recovery_steps: [
      'Force password resets for any accounts that were successfully compromised',
      'Monitor accounts for 30 days for signs of unauthorized access',
      'Review and tighten access control policies',
      'Audit and remove unnecessary privileged accounts',
    ],
  },
  {
    id: 'builtin-rogue-ap',
    attack_type: 'rogue_ap',
    name: 'Rogue Access Point Response Playbook',
    category: 'Network & Access Attacks',
    detection_steps: [
      'Conduct a wireless site survey to identify unauthorized access points',
      'Monitor for SSIDs matching or resembling your organization name',
      'Review wireless controller logs for unregistered access points',
      'Check for devices connected to the network via unauthorized AP',
    ],
    containment_steps: [
      'Physically locate and disable the rogue access point',
      'Deauthenticate all clients connected to the rogue AP',
      'Block the rogue AP MAC address at the wireless controller',
      'Notify users who may have connected to the rogue AP',
    ],
    eradication_steps: [
      'Remove the rogue device from the premises',
      'Implement 802.1X port authentication on all network ports',
      'Deploy wireless intrusion prevention system (WIPS)',
      'Audit physical security to prevent future unauthorized device placement',
    ],
    recovery_steps: [
      'Rotate WiFi credentials for affected networks',
      'Rotate credentials for users who connected to the rogue AP',
      'Implement regular wireless audits as a preventive measure',
      'Document the incident and update physical security policies',
    ],
  },
  {
    id: 'builtin-sql-injection',
    attack_type: 'sql_injection',
    name: 'SQL Injection Response Playbook',
    category: 'Application & Data Attacks',
    detection_steps: [
      'Audit database logs for unusual queries (UNION SELECT, DROP, OR 1=1 patterns)',
      'Review web application firewall (WAF) logs for SQL injection signatures',
      'Check application error logs for database errors triggered by malformed input',
      'Identify which tables and data may have been accessed or exfiltrated',
      'Review API request logs for unexpected query parameters',
    ],
    containment_steps: [
      'Take the vulnerable web form or endpoint offline immediately',
      'Block the attacking IP(s) at the WAF and firewall',
      'Revoke database credentials that may have been exposed',
      'Enable WAF rules to block common SQL injection patterns',
    ],
    eradication_steps: [
      'Patch the vulnerable code: implement parameterized queries / prepared statements',
      'Apply the Principle of Least Privilege to all database user roles',
      'Remove any unauthorized database accounts or stored procedures created by attacker',
      'Conduct a full code review for similar injection vulnerabilities',
    ],
    recovery_steps: [
      'Restore any exfiltrated or corrupted data from clean backups',
      'Redeploy the patched application after security review',
      'Notify affected users if PII was potentially exposed',
      'File breach notifications as required by applicable regulations',
      'Conduct penetration testing to verify the fix is complete',
    ],
  },
  {
    id: 'builtin-api-breach',
    attack_type: 'api_breach',
    name: 'API Breach Response Playbook',
    category: 'Application & Data Attacks',
    detection_steps: [
      'Review API gateway logs for unauthorized token use or unusual request patterns',
      'Monitor for bulk data exports, unexpected GET requests on sensitive endpoints',
      'Check for API key usage from unexpected geographic locations or at unusual hours',
      'Review OAuth token grants for suspicious or unknown applications',
      'Audit rate limit violations and 4xx/5xx error spikes in API logs',
    ],
    containment_steps: [
      'Immediately revoke all compromised API keys and OAuth tokens',
      'Block the attacking IP or API consumer at the gateway',
      'Temporarily disable the affected API endpoint if actively being abused',
      'Enable enhanced logging on all API endpoints',
    ],
    eradication_steps: [
      'Rotate all API keys and issue new keys to legitimate consumers',
      'Implement proper authentication and authorization on all endpoints',
      'Apply rate limiting, scoping, and input validation to API endpoints',
      'Remove any over-privileged API roles or tokens',
    ],
    recovery_steps: [
      'Re-enable the API endpoint after patching and validation',
      'Notify affected API consumers of the key rotation',
      'Notify affected users if their data was accessed',
      'Conduct an API security audit using OWASP API Security Top 10',
      'Implement API security monitoring and anomaly detection',
    ],
  },
  {
    id: 'builtin-insider-threat',
    attack_type: 'insider_threat',
    name: 'Insider Threat Response Playbook',
    category: 'Application & Data Attacks',
    detection_steps: [
      'Review Data Loss Prevention (DLP) alerts for large data exports or uploads',
      'Audit access logs for employees accessing data outside their normal scope',
      'Monitor for bulk downloads, mass email forwards, or USB transfers',
      'Review after-hours access to sensitive systems and data',
      'Check for user account activity after termination notices',
    ],
    containment_steps: [
      'Immediately revoke the suspected insider\'s access to all systems',
      'Preserve all relevant logs and evidence before the user is aware',
      'Engage HR, Legal, and management per your insider threat policy',
      'Prevent further data exfiltration by blocking all upload channels',
    ],
    eradication_steps: [
      'Disable all accounts, VPN access, and physical badges for the insider',
      'Apply Principle of Least Privilege to prevent future over-access',
      'Audit and revoke access for all departing employees',
      'Implement user behavior analytics (UBA) to detect future anomalies',
    ],
    recovery_steps: [
      'Preserve evidence for potential legal or law enforcement proceedings',
      'Recover or delete any data that was inappropriately exfiltrated',
      'Conduct an access review across all sensitive systems',
      'Strengthen offboarding procedures to prevent future incidents',
      'Document findings and update the insider threat program',
    ],
  },
]

export function getBuiltInPlaybookByType(attackType: AttackType): BuiltInPlaybook | undefined {
  return BUILT_IN_PLAYBOOKS.find((p) => p.attack_type === attackType)
}

export function calculateSeverity(
  dataSensitivity: number,
  attackType: AttackType,
  systemsHitCount: number,
): { score: number; level: 'low' | 'medium' | 'high' | 'critical'; weight: number } {
  const weight = ATTACK_TYPE_WEIGHTS[attackType] ?? 3
  const score = dataSensitivity + weight + Math.min(systemsHitCount, 3)

  let level: 'low' | 'medium' | 'high' | 'critical'
  if (score <= 6) level = 'low'
  else if (score <= 9) level = 'medium'
  else if (score <= 11) level = 'high'
  else level = 'critical'

  return { score, level, weight }
}
