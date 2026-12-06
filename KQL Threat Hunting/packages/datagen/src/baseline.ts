import { faker } from '@faker-js/faker';

export interface UserEntity {
  id: string;
  upn: string;
  name: string;
  ip: string;
  country: string;
  device: string;
}

export function generateBenignUsers(count: number, seed: number): UserEntity[] {
  faker.seed(seed);
  const users: UserEntity[] = [];

  const internalSubnet = '198.51.100.';

  for (let i = 1; i <= count; i++) {
    const pad = String(i).padStart(3, '0');
    const firstName = faker.person.firstName();
    const lastName = faker.person.lastName();
    users.push({
      id: faker.string.uuid(),
      upn: `user${pad}@contoso.test`,
      name: `${firstName} ${lastName}`,
      ip: `${internalSubnet}${10 + (i % 240)}`,
      country: i % 20 === 0 ? 'GB' : 'US',
      device: `WORKSTATION-${pad}`
    });
  }

  return users;
}

export function generateBaselineSigninLogs(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];

  for (const user of users) {
    // Normal successful logins
    const loginCount = faker.number.int({ min: 2, max: 5 });
    for (let k = 0; k < loginCount; k++) {
      const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
      const eventTime = new Date(startTime.getTime() + offsetMinutes * 60 * 1000).toISOString();

      events.push({
        TimeGenerated: eventTime,
        UserPrincipalName: user.upn,
        UserId: user.id,
        IPAddress: user.ip,
        ResultType: "0",
        ResultDescription: "Success",
        AppDisplayName: faker.helpers.arrayElement(["Microsoft Teams", "Office 365 Exchange Online", "SharePoint Online"]),
        AppId: faker.string.uuid(),
        UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        Location: user.country,
        LocationDetails: { countryOrRegion: user.country, city: user.country === 'GB' ? 'London' : 'Seattle' },
        DeviceDetail: { deviceId: faker.string.uuid(), operatingSystem: "Windows 11" },
        ConditionalAccessStatus: "success"
      });
    }

    // Occasional benign password typo (1 typo per 5 users, never multiple accounts)
    if (faker.number.int({ min: 1, max: 5 }) === 1) {
      const offsetMinutes = faker.number.int({ min: 5, max: durationHours * 60 - 15 });
      const typoTime = new Date(startTime.getTime() + offsetMinutes * 60 * 1000).toISOString();

      events.push({
        TimeGenerated: typoTime,
        UserPrincipalName: user.upn,
        UserId: user.id,
        IPAddress: user.ip,
        ResultType: "50126",
        ResultDescription: "Error validating credentials due to invalid username or password.",
        AppDisplayName: "Office 365 Exchange Online",
        AppId: faker.string.uuid(),
        UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        Location: user.country,
        LocationDetails: { countryOrRegion: user.country, city: "Seattle" },
        DeviceDetail: { deviceId: faker.string.uuid(), operatingSystem: "Windows 11" },
        ConditionalAccessStatus: "failure"
      });
    }
  }

  // Shared corporate NAT egress (5 users sharing one corporate NAT IP, each signing in cleanly)
  const corpNatIp = '198.51.100.250';
  for (const user of users.slice(0, 5)) {
    events.push({
      TimeGenerated: new Date(startTime.getTime() + 75 * 60_000).toISOString(),
      UserPrincipalName: user.upn,
      UserId: user.id,
      IPAddress: corpNatIp,
      ResultType: "0",
      ResultDescription: "Success",
      AppDisplayName: "Microsoft Teams",
      AppId: faker.string.uuid(),
      UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
      Location: user.country,
      LocationDetails: { countryOrRegion: user.country, city: "Seattle" },
      DeviceDetail: { deviceId: faker.string.uuid(), operatingSystem: "Windows 11" },
      ConditionalAccessStatus: "success"
    });
  }

  // Legitimate VPN reconnect (same user, nearby city > 4h apart, below 800 km/h)
  if (users.length > 0) {
    const vpnUser = users[0];
    events.push({
      TimeGenerated: new Date(startTime.getTime() + 30 * 60_000).toISOString(),
      UserPrincipalName: vpnUser.upn,
      UserId: vpnUser.id,
      IPAddress: vpnUser.ip,
      ResultType: "0",
      ResultDescription: "Success",
      AppDisplayName: "Microsoft Teams",
      AppId: faker.string.uuid(),
      UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
      Location: "US",
      LocationDetails: { countryOrRegion: "US", city: "Seattle", geoCoordinates: { latitude: 47.6062, longitude: -122.3321 } },
      DeviceDetail: { deviceId: faker.string.uuid(), operatingSystem: "Windows 11" },
      ConditionalAccessStatus: "success"
    });
    events.push({
      TimeGenerated: new Date(startTime.getTime() + 300 * 60_000).toISOString(),
      UserPrincipalName: vpnUser.upn,
      UserId: vpnUser.id,
      IPAddress: '198.51.100.251',
      ResultType: "0",
      ResultDescription: "Success",
      AppDisplayName: "SharePoint Online",
      AppId: faker.string.uuid(),
      UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
      Location: "US",
      LocationDetails: { countryOrRegion: "US", city: "Bellevue", geoCoordinates: { latitude: 47.6101, longitude: -122.2015 } },
      DeviceDetail: { deviceId: faker.string.uuid(), operatingSystem: "Windows 11" },
      ConditionalAccessStatus: "success"
    });
  }

  // High-volume service account performing scheduled automated sign-ins
  for (let s = 0; s < 12; s++) {
    events.push({
      TimeGenerated: new Date(startTime.getTime() + (s * 45 + 15) * 60_000).toISOString(),
      UserPrincipalName: 'svc_backup_sync@contoso.test',
      UserId: '00000000-0000-0000-0000-000000000999',
      IPAddress: '198.51.100.240',
      ResultType: '0',
      ResultDescription: 'Success',
      AppDisplayName: 'Azure Backup Service',
      AppId: faker.string.uuid(),
      UserAgent: 'AzureBackupAgent/2.0',
      Location: 'US',
      LocationDetails: { countryOrRegion: 'US', city: 'Seattle' },
      DeviceDetail: { deviceId: faker.string.uuid(), operatingSystem: 'Windows Server 2022' },
      ConditionalAccessStatus: 'success'
    });
  }

  return events;
}

export function generateBaselineProcessEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];

  for (const user of users) {
    const eventCount = faker.number.int({ min: 3, max: 8 });
    for (let k = 0; k < eventCount; k++) {
      const offsetMinutes = faker.number.int({ min: 5, max: durationHours * 60 - 5 });
      const eventTime = new Date(startTime.getTime() + offsetMinutes * 60 * 1000).toISOString();

      const benignApp = faker.helpers.arrayElement([
        { exe: "msedge.exe", path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", cmd: "msedge.exe --profile-directory=Default", parent: "explorer.exe" },
        { exe: "OUTLOOK.EXE", path: "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", cmd: "OUTLOOK.EXE /recycle", parent: "explorer.exe" },
        { exe: "teams.exe", path: "C:\\Users\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe", cmd: "teams.exe --process-start-args", parent: "explorer.exe" },
        { exe: "notepad.exe", path: "C:\\Windows\\System32\\notepad.exe", cmd: "notepad.exe", parent: "explorer.exe" }
      ]);

      events.push({
        Timestamp: eventTime,
        DeviceId: faker.string.uuid(),
        DeviceName: `${user.device}.corp.contoso.test`,
        ActionType: "ProcessCreated",
        FileName: benignApp.exe,
        FolderPath: benignApp.path,
        SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
        ProcessCommandLine: benignApp.cmd,
        ProcessIntegrityLevel: "Medium",
        ProcessTokenElevation: "TokenElevationTypeLimited",
        AccountName: user.name.toLowerCase().replace(' ', '.'),
        AccountDomain: "CONTOSO",
        InitiatingProcessFileName: benignApp.parent,
        InitiatingProcessCommandLine: benignApp.parent,
        InitiatingProcessParentFileName: "wininit.exe",
        InitiatingProcessAccountName: user.name.toLowerCase().replace(' ', '.')
      });
    }
  }

  // Approved software deployment (msiexec) and scheduled enterprise administration
  events.push({
    Timestamp: new Date(startTime.getTime() + 40 * 60_000).toISOString(),
    DeviceId: faker.string.uuid(),
    DeviceName: 'MGMT-01.corp.contoso.test',
    ActionType: 'ProcessCreated',
    FileName: 'msiexec.exe',
    FolderPath: 'C:\\Windows\\System32\\msiexec.exe',
    SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
    ProcessCommandLine: 'msiexec.exe /i \\\\corp-dfs\\software\\ContosoAgent.msi /qn',
    ProcessIntegrityLevel: 'High',
    ProcessTokenElevation: 'TokenElevationTypeFull',
    AccountName: 'svc_sccm',
    AccountDomain: 'CONTOSO',
    InitiatingProcessFileName: 'CcmExec.exe',
    InitiatingProcessCommandLine: 'C:\\Windows\\CCM\\CcmExec.exe',
    InitiatingProcessParentFileName: 'services.exe',
    InitiatingProcessAccountName: 'SYSTEM'
  });

  // Legitimate administrative PowerShell (signed script, no encoded obfuscation or download cradle)
  events.push({
    Timestamp: new Date(startTime.getTime() + 55 * 60_000).toISOString(),
    DeviceId: faker.string.uuid(),
    DeviceName: 'MGMT-01.corp.contoso.test',
    ActionType: 'ProcessCreated',
    FileName: 'powershell.exe',
    FolderPath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
    ProcessCommandLine: 'powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\\ProgramData\\Contoso\\Admin\\HealthCheck.ps1',
    ProcessIntegrityLevel: 'High',
    ProcessTokenElevation: 'TokenElevationTypeFull',
    AccountName: 'svc_sccm',
    AccountDomain: 'CONTOSO',
    InitiatingProcessFileName: 'CcmExec.exe',
    InitiatingProcessCommandLine: 'C:\\Windows\\CCM\\CcmExec.exe',
    InitiatingProcessParentFileName: 'services.exe',
    InitiatingProcessAccountName: 'SYSTEM'
  });

  // Backup and synchronization activity (robocopy launched by VSSVC)
  events.push({
    Timestamp: new Date(startTime.getTime() + 70 * 60_000).toISOString(),
    DeviceId: faker.string.uuid(),
    DeviceName: 'FS-01.corp.contoso.test',
    ActionType: 'ProcessCreated',
    FileName: 'robocopy.exe',
    FolderPath: 'C:\\Windows\\System32\\robocopy.exe',
    SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
    ProcessCommandLine: 'robocopy.exe D:\\Shares E:\\BackupSnapshot /MIR /R:1 /W:1',
    ProcessIntegrityLevel: 'High',
    ProcessTokenElevation: 'TokenElevationTypeFull',
    AccountName: 'svc_backup_sync',
    AccountDomain: 'CONTOSO',
    InitiatingProcessFileName: 'VSSVC.exe',
    InitiatingProcessCommandLine: 'C:\\Windows\\System32\\vssvc.exe',
    InitiatingProcessParentFileName: 'services.exe',
    InitiatingProcessAccountName: 'SYSTEM'
  });

  // Scheduled enterprise maintenance query (benign query, not task creation)
  events.push({
    Timestamp: new Date(startTime.getTime() + 85 * 60_000).toISOString(),
    DeviceId: faker.string.uuid(),
    DeviceName: 'MGMT-01.corp.contoso.test',
    ActionType: 'ProcessCreated',
    FileName: 'schtasks.exe',
    FolderPath: 'C:\\Windows\\System32\\schtasks.exe',
    SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
    ProcessCommandLine: 'schtasks.exe /Query /TN "\\Contoso\\NightlyPatch" /FO LIST',
    ProcessIntegrityLevel: 'High',
    ProcessTokenElevation: 'TokenElevationTypeFull',
    AccountName: 'SYSTEM',
    AccountDomain: 'NT AUTHORITY',
    InitiatingProcessFileName: 'svchost.exe',
    InitiatingProcessCommandLine: 'C:\\Windows\\System32\\svchost.exe -k netsvcs',
    InitiatingProcessParentFileName: 'services.exe',
    InitiatingProcessAccountName: 'SYSTEM'
  });

  // Approved software deployment via winget
  events.push({
    Timestamp: new Date(startTime.getTime() + 95 * 60_000).toISOString(),
    DeviceId: faker.string.uuid(),
    DeviceName: 'WORKSTATION-001.corp.contoso.test',
    ActionType: 'ProcessCreated',
    FileName: 'winget.exe',
    FolderPath: 'C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller\\winget.exe',
    SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
    ProcessCommandLine: 'winget.exe upgrade --id Microsoft.VisualStudioCode --silent',
    ProcessIntegrityLevel: 'Medium',
    ProcessTokenElevation: 'TokenElevationTypeLimited',
    AccountName: 'svc_sccm',
    AccountDomain: 'CONTOSO',
    InitiatingProcessFileName: 'CcmExec.exe',
    InitiatingProcessCommandLine: 'C:\\Windows\\CCM\\CcmExec.exe',
    InitiatingProcessParentFileName: 'services.exe',
    InitiatingProcessAccountName: 'SYSTEM'
  });

  return events;
}

export function generateBaselineCloudEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];

  for (const user of users) {
    // Normal routine file download (1-3 files over a workday)
    const downloadCount = faker.number.int({ min: 1, max: 3 });
    for (let k = 0; k < downloadCount; k++) {
      const offsetMinutes = faker.number.int({ min: 15, max: durationHours * 60 - 15 });
      const eventTime = new Date(startTime.getTime() + offsetMinutes * 60 * 1000).toISOString();

      events.push({
        Timestamp: eventTime,
        ActionType: "FileDownloaded",
        Application: "Microsoft SharePoint Online",
        AccountDisplayName: user.name,
        AccountId: user.upn,
        AccountType: "Regular",
        IPAddress: user.ip,
        CountryCode: user.country,
        City: "Seattle",
        UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        ActivityType: "FileDownloaded",
        ActivityObjects: [`https://contoso.sharepoint.test/sites/general/Shared Documents/Report_${k}.docx`],
        RawEventData: { ClientIP: user.ip, Operation: "FileDownloaded" }
      });
    }
  }

  // Legitimate OneDrive bulk synchronization below exfiltration threshold (15 files)
  if (users.length > 0) {
    const syncUser = users[0];
    for (let f = 0; f < 15; f++) {
      events.push({
        Timestamp: new Date(startTime.getTime() + (120 + f) * 60_000).toISOString(),
        ActionType: 'FileDownloaded',
        Application: 'Microsoft OneDrive for Business',
        AccountDisplayName: syncUser.name,
        AccountId: syncUser.upn,
        AccountType: 'Regular',
        IPAddress: syncUser.ip,
        CountryCode: syncUser.country,
        City: 'Seattle',
        UserAgent: 'OneDriveSyncEngine/24.1',
        ActivityType: 'FileDownloaded',
        ActivityObjects: [`https://contoso.sharepoint.test/personal/sync/Documents/Archive_${f}.pdf`],
        RawEventData: { ClientIP: syncUser.ip, Operation: 'FileDownloaded' }
      });
    }
  }

  return events;
}

export const ALL_BASELINE_TABLES = [
  'SigninLogs',
  'DeviceProcessEvents',
  'CloudAppEvents',
  'DeviceRegistryEvents',
  'DeviceNetworkEvents',
  'DeviceFileEvents',
  'DeviceEvents',
  'DeviceLogonEvents',
  'AzureActivity',
  'AuditLogs',
  'EmailAttachmentInfo',
  'UrlClickEvents'
] as const;

export function generateBaselineRegistryEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 15)) {
    const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
    events.push({
      Timestamp: new Date(startTime.getTime() + offsetMinutes * 60_000).toISOString(),
      DeviceId: faker.string.uuid(),
      DeviceName: `${user.device}.corp.contoso.test`,
      ActionType: 'RegistryValueSet',
      RegistryKey: 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\EdgeUpdate\\ClientState',
      RegistryValueName: 'LastCheckSuccess',
      RegistryValueData: '2026-11-05T08:00:00Z',
      PreviousRegistryValueData: '2026-11-04T08:00:00Z',
      InitiatingProcessFileName: 'MicrosoftEdgeUpdate.exe',
      InitiatingProcessCommandLine: 'MicrosoftEdgeUpdate.exe /ua /installsource scheduler',
      InitiatingProcessAccountName: 'SYSTEM'
    });
  }
  return events;
}

export function generateBaselineNetworkEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  // 1. Irregular human HTTPS browsing (high jitter, < 15 connections) + internal DNS
  for (const user of users.slice(0, 15)) {
    const baseMs = startTime.getTime() + faker.number.int({ min: 10, max: 120 }) * 60_000;
    const pid = 2100 + faker.number.int({ min: 1, max: 500 });
    const creationTime = new Date(baseMs - 30_000).toISOString();
    // High-jitter human intervals (12s, 145s, 29s, 410s, 18s)
    const deltas = [0, 12_000, 157_000, 186_000, 596_000, 614_000];
    for (let i = 0; i < deltas.length; i++) {
      events.push({
        Timestamp: new Date(baseMs + deltas[i]).toISOString(),
        DeviceId: faker.string.uuid(),
        DeviceName: `${user.device}.corp.contoso.test`,
        ActionType: 'ConnectionSuccess',
        RemoteIP: '203.0.113.200',
        RemotePort: 443,
        RemoteUrl: 'https://portal.microsoft.example',
        LocalIP: user.ip,
        LocalPort: 50000 + i,
        Protocol: 'Tcp',
        InitiatingProcessFileName: 'msedge.exe',
        InitiatingProcessId: pid,
        InitiatingProcessCreationTime: creationTime,
        InitiatingProcessCommandLine: 'msedge.exe --profile-directory=Default',
        InitiatingProcessAccountName: user.name.toLowerCase().replace(' ', '.')
      });
    }
    // Internal DNS lookup
    events.push({
      Timestamp: new Date(baseMs + 5_000).toISOString(),
      DeviceId: faker.string.uuid(),
      DeviceName: `${user.device}.corp.contoso.test`,
      ActionType: 'ConnectionSuccess',
      RemoteIP: '10.10.0.2',
      RemotePort: 53,
      RemoteUrl: '',
      LocalIP: user.ip,
      LocalPort: 54001,
      Protocol: 'Udp',
      InitiatingProcessFileName: 'svchost.exe',
      InitiatingProcessId: 880,
      InitiatingProcessCreationTime: startTime.toISOString(),
      InitiatingProcessCommandLine: 'svchost.exe -k NetworkService -p -s Dnscache',
      InitiatingProcessAccountName: 'NETWORK SERVICE'
    });
  }

  // 2. Approved SMB connections from System / SearchIndexer.exe across 6 hosts (excluded by benignSystemProcs)
  const smbBase = startTime.getTime() + 60 * 60_000;
  for (let i = 1; i <= 6; i++) {
    events.push({
      Timestamp: new Date(smbBase + i * 10_000).toISOString(),
      DeviceId: 'dc-baseline-id',
      DeviceName: 'FS-01.corp.contoso.test',
      ActionType: 'ConnectionSuccess',
      RemoteIP: `198.51.100.${210 + i}`,
      RemotePort: 445,
      RemoteUrl: '',
      LocalIP: '198.51.100.5',
      LocalPort: 55000 + i,
      Protocol: 'Tcp',
      InitiatingProcessFileName: 'System',
      InitiatingProcessId: 4,
      InitiatingProcessCreationTime: startTime.toISOString(),
      InitiatingProcessCommandLine: 'System',
      InitiatingProcessAccountName: 'SYSTEM'
    });
  }
  return events;
}

export function generateBaselineFileEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 15)) {
    const baseMs = startTime.getTime() + faker.number.int({ min: 15, max: durationHours * 60 - 15 }) * 60_000;
    // Normal Word save / temp-to-docx rename & OneDrive sync
    events.push({
      Timestamp: new Date(baseMs).toISOString(),
      DeviceId: faker.string.uuid(),
      DeviceName: `${user.device}.corp.contoso.test`,
      ActionType: 'FileCreated',
      FileName: 'Budget_Draft.docx',
      PreviousFileName: '',
      FolderPath: 'C:\\Users\\Documents',
      SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
      InitiatingProcessFileName: 'winword.exe',
      InitiatingProcessId: 3100,
      InitiatingProcessSHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
      InitiatingProcessCommandLine: 'winword.exe',
      InitiatingProcessAccountName: user.name.toLowerCase().replace(' ', '.')
    });
    events.push({
      Timestamp: new Date(baseMs + 5_000).toISOString(),
      DeviceId: faker.string.uuid(),
      DeviceName: `${user.device}.corp.contoso.test`,
      ActionType: 'FileRenamed',
      FileName: 'Budget_Draft.docx',
      PreviousFileName: '~WRL0001.tmp',
      FolderPath: 'C:\\Users\\Documents',
      SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
      InitiatingProcessFileName: 'winword.exe',
      InitiatingProcessId: 3100,
      InitiatingProcessSHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
      InitiatingProcessCommandLine: 'winword.exe',
      InitiatingProcessAccountName: user.name.toLowerCase().replace(' ', '.')
    });
  }
  return events;
}

export function generateBaselineDeviceEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 10)) {
    const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
    const ts = new Date(startTime.getTime() + offsetMinutes * 60_000).toISOString();
    // Legitimate Defender AV inspection of lsass.exe
    events.push({
      Timestamp: ts,
      DeviceId: faker.string.uuid(),
      DeviceName: `${user.device}.corp.contoso.test`,
      ActionType: 'OpenProcessApiCall',
      FileName: 'lsass.exe',
      FolderPath: 'C:\\Windows\\System32\\lsass.exe',
      AccountName: 'SYSTEM',
      InitiatingProcessFileName: 'MsMpEng.exe',
      InitiatingProcessCommandLine: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe',
      AdditionalFields: { TargetProcessFileName: 'lsass.exe', DesiredAccess: '0x1010' }
    });
    // Legitimate service installation under Program Files
    events.push({
      Timestamp: ts,
      DeviceId: faker.string.uuid(),
      DeviceName: `${user.device}.corp.contoso.test`,
      ActionType: 'ServiceInstalled',
      FileName: 'ContosoAgent.exe',
      FolderPath: 'C:\\Program Files\\Contoso\\Agent\\ContosoAgent.exe',
      AccountName: 'SYSTEM',
      InitiatingProcessFileName: 'msiexec.exe',
      InitiatingProcessCommandLine: 'msiexec.exe /i ContosoAgent.msi /quiet',
      AdditionalFields: { ServiceName: 'ContosoAgent', ImagePath: 'C:\\Program Files\\Contoso\\Agent\\ContosoAgent.exe' }
    });
  }
  return events;
}

export function generateBaselineLogonEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 15)) {
    const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
    events.push({
      Timestamp: new Date(startTime.getTime() + offsetMinutes * 60_000).toISOString(),
      DeviceId: faker.string.uuid(),
      DeviceName: `${user.device}.corp.contoso.test`,
      ActionType: 'LogonSuccess',
      LogonType: 'Interactive',
      AccountName: user.name.toLowerCase().replace(' ', '.'),
      AccountDomain: 'CONTOSO',
      RemoteIP: user.ip,
      RemoteDeviceName: `${user.device}.corp.contoso.test`,
      IsLocalAdmin: false
    });
  }
  // 2 normal admin RDP logons (below minHosts = 4 fan-out threshold)
  for (let i = 1; i <= 2; i++) {
    events.push({
      Timestamp: new Date(startTime.getTime() + (30 + i * 5) * 60_000).toISOString(),
      DeviceId: faker.string.uuid(),
      DeviceName: `MGMT-0${i}.corp.contoso.test`,
      ActionType: 'LogonSuccess',
      LogonType: 'RemoteInteractive',
      AccountName: 'it_admin',
      AccountDomain: 'CONTOSO',
      RemoteIP: '198.51.100.12',
      RemoteDeviceName: 'ADMIN-WS-01.corp.contoso.test',
      IsLocalAdmin: true
    });
  }
  return events;
}

export function generateBaselineAzureActivity(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 10)) {
    const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
    events.push({
      TimeGenerated: new Date(startTime.getTime() + offsetMinutes * 60_000).toISOString(),
      OperationNameValue: 'Microsoft.Compute/virtualMachines/write',
      ActivityStatusValue: 'Succeeded',
      Caller: user.upn,
      CallerIpAddress: user.ip,
      ResourceGroup: 'rg-dev-sandbox',
      SubscriptionId: '00000000-0000-0000-0000-000000000001',
      ResourceId: '/subscriptions/0001/resourceGroups/rg-dev-sandbox/providers/Microsoft.Compute/virtualMachines/dev-vm-01',
      CategoryValue: 'Administrative'
    });
  }
  // Single approved VM deletion (below deletionThreshold = 3)
  events.push({
    TimeGenerated: new Date(startTime.getTime() + 90 * 60_000).toISOString(),
    OperationNameValue: 'Microsoft.Compute/virtualMachines/delete',
    ActivityStatusValue: 'Succeeded',
    Caller: 'devops_bot@contoso.test',
    CallerIpAddress: '198.51.100.10',
    ResourceGroup: 'rg-ephemeral-ci',
    SubscriptionId: '00000000-0000-0000-0000-000000000001',
    ResourceId: '/subscriptions/0001/resourceGroups/rg-ephemeral-ci/providers/Microsoft.Compute/virtualMachines/ci-runner-01',
    CategoryValue: 'Administrative'
  });
  return events;
}

export function generateBaselineAuditLogs(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 10)) {
    const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
    // Benign OAuth consent with standard User.Read scope (not Mail.ReadWrite / Files.ReadWrite.All)
    events.push({
      TimeGenerated: new Date(startTime.getTime() + offsetMinutes * 60_000).toISOString(),
      Id: faker.string.uuid(),
      OperationName: 'Consent to application',
      Category: 'ApplicationManagement',
      Result: 'success',
      ResultDescription: 'Successfully consented to application',
      InitiatedBy: { user: { userPrincipalName: user.upn, ipAddress: user.ip } },
      TargetResources: [
        {
          id: faker.string.uuid(),
          displayName: 'Contoso Intranet Portal',
          modifiedProperties: [
            { displayName: 'ConsentContext.IsAdminConsent', newValue: 'False' },
            { displayName: 'ConsentAction.Permissions', newValue: 'User.Read openid profile' }
          ]
        }
      ],
      AdditionalDetails: []
    });
  }
  // Benign non-privileged role assignment (Directory Readers)
  events.push({
    TimeGenerated: new Date(startTime.getTime() + 45 * 60_000).toISOString(),
    Id: faker.string.uuid(),
    OperationName: 'Add member to role',
    Category: 'RoleManagement',
    Result: 'success',
    ResultDescription: 'Added member to Directory Readers role',
    InitiatedBy: { user: { userPrincipalName: 'iam_admin@contoso.test', ipAddress: '198.51.100.15' } },
    TargetResources: [
      {
        id: faker.string.uuid(),
        userPrincipalName: 'user002@contoso.test',
        modifiedProperties: [
          { displayName: 'Role.ObjectID', newValue: faker.string.uuid() },
          { displayName: 'Role.DisplayName', newValue: 'Directory Readers' }
        ]
      }
    ],
    AdditionalDetails: []
  });
  return events;
}

export function generateBaselineEmailAttachmentInfo(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 15)) {
    const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
    const ext = faker.helpers.arrayElement(['pdf', 'docx', 'xlsx']);
    events.push({
      Timestamp: new Date(startTime.getTime() + offsetMinutes * 60_000).toISOString(),
      NetworkMessageId: faker.string.uuid(),
      SenderFromAddress: 'hr-updates@contoso.test',
      RecipientEmailAddress: user.upn,
      FileName: `Benefits_Summary.${ext}`,
      FileType: ext,
      SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
      ThreatTypes: 'None',
      DetectionMethods: 'None'
    });
  }
  return events;
}

export function generateBaselineUrlClickEvents(
  users: UserEntity[],
  startTime: Date,
  durationHours: number
): Record<string, any>[] {
  const events: Record<string, any>[] = [];
  for (const user of users.slice(0, 15)) {
    const offsetMinutes = faker.number.int({ min: 10, max: durationHours * 60 - 10 });
    events.push({
      Timestamp: new Date(startTime.getTime() + offsetMinutes * 60_000).toISOString(),
      AccountUpn: user.upn,
      IPAddress: user.ip,
      Url: 'https://intranet.contoso.test/handbook',
      ClickType: 'Regular',
      ActionType: 'ClickAllowed',
      ThreatTypes: 'None',
      NetworkMessageId: faker.string.uuid()
    });
  }
  return events;
}

