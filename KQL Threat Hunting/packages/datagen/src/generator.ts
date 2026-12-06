import fs from 'node:fs';
import YAML from 'yaml';
import { faker } from '@faker-js/faker';
import {
  generateBenignUsers,
  generateBaselineSigninLogs,
  generateBaselineProcessEvents,
  generateBaselineCloudEvents,
  generateBaselineRegistryEvents,
  generateBaselineNetworkEvents,
  generateBaselineFileEvents,
  generateBaselineDeviceEvents,
  generateBaselineLogonEvents,
  generateBaselineAzureActivity,
  generateBaselineAuditLogs,
  generateBaselineEmailAttachmentInfo,
  generateBaselineUrlClickEvents,
  UserEntity
} from './baseline.js';

export interface ScenarioDefinition {
  id: string;
  title: string;
  seed: number;
  window: {
    start: string;
    duration: string;
  };
  baseline: {
    users: number;
    tables: string[];
  };
  steps: Array<{
    at: string;
    actor?: string;
    action: string;
    table: string;
    attack?: string;
    user?: string;
    targets?: number;
    process?: string;
    parent?: string;
    command?: string;
    details?: Record<string, any>;
  }>;
}

export function parseDurationHours(durationStr: string): number {
  const match = durationStr.match(/^(\d+)h$/);
  return match ? parseInt(match[1], 10) : 6;
}

export function parseOffsetMinutes(offsetStr: string): number {
  const match = offsetStr.match(/^\+(\d+):(\d+)$/);
  if (match) {
    return parseInt(match[1], 10) * 60 + parseInt(match[2], 10);
  }
  return 0;
}

export function generateScenarioDataset(scenario: ScenarioDefinition): Map<string, Record<string, any>[]> {
  const dataset = new Map<string, Record<string, any>[]>();
  const startTime = new Date(scenario.window.start);
  const durationHours = parseDurationHours(scenario.window.duration);

  faker.seed(scenario.seed);
  const users = generateBenignUsers(scenario.baseline.users, scenario.seed);

  // 1. Generate Baseline Data
  for (const table of scenario.baseline.tables) {
    if (table === 'SigninLogs') {
      dataset.set('SigninLogs', generateBaselineSigninLogs(users, startTime, durationHours));
    } else if (table === 'DeviceProcessEvents') {
      dataset.set('DeviceProcessEvents', generateBaselineProcessEvents(users, startTime, durationHours));
    } else if (table === 'CloudAppEvents') {
      dataset.set('CloudAppEvents', generateBaselineCloudEvents(users, startTime, durationHours));
    } else if (table === 'DeviceRegistryEvents') {
      dataset.set('DeviceRegistryEvents', generateBaselineRegistryEvents(users, startTime, durationHours));
    } else if (table === 'DeviceNetworkEvents') {
      dataset.set('DeviceNetworkEvents', generateBaselineNetworkEvents(users, startTime, durationHours));
    } else if (table === 'DeviceFileEvents') {
      dataset.set('DeviceFileEvents', generateBaselineFileEvents(users, startTime, durationHours));
    } else if (table === 'DeviceEvents') {
      dataset.set('DeviceEvents', generateBaselineDeviceEvents(users, startTime, durationHours));
    } else if (table === 'DeviceLogonEvents') {
      dataset.set('DeviceLogonEvents', generateBaselineLogonEvents(users, startTime, durationHours));
    } else if (table === 'AzureActivity') {
      dataset.set('AzureActivity', generateBaselineAzureActivity(users, startTime, durationHours));
    } else if (table === 'AuditLogs') {
      dataset.set('AuditLogs', generateBaselineAuditLogs(users, startTime, durationHours));
    } else if (table === 'EmailAttachmentInfo') {
      dataset.set('EmailAttachmentInfo', generateBaselineEmailAttachmentInfo(users, startTime, durationHours));
    } else if (table === 'UrlClickEvents') {
      dataset.set('UrlClickEvents', generateBaselineUrlClickEvents(users, startTime, durationHours));
    }
  }

  // 2. Inject Attack Steps
  for (const step of scenario.steps) {
    const offsetMins = parseOffsetMinutes(step.at);
    const stepTime = new Date(startTime.getTime() + offsetMins * 60 * 1000).toISOString();
    const tableList = dataset.get(step.table) || [];

    if (step.table === 'SigninLogs') {
      if (step.action === 'spray') {
        const count = step.targets || 30;
        for (let i = 0; i < count; i++) {
          const targetUser = users[i % users.length];
          tableList.push({
            TimeGenerated: stepTime,
            UserPrincipalName: targetUser.upn,
            UserId: targetUser.id,
            IPAddress: step.actor || '203.0.113.50',
            ResultType: step.details?.resultType || '50126',
            ResultDescription: step.details?.resultDescription || 'Invalid password',
            AppDisplayName: 'Office 365 Exchange Online',
            AppId: faker.string.uuid(),
            UserAgent: 'Python-requests/2.28.1',
            Location: 'RU',
            LocationDetails: { countryOrRegion: 'RU', city: 'Moscow' },
            DeviceDetail: { operatingSystem: 'Linux' },
            ConditionalAccessStatus: 'failure'
          });
        }
      } else if (step.action === 'success') {
        const upn = step.user || 'user017@contoso.test';
        const matchedUser = users.find(u => u.upn === upn);
        tableList.push({
          TimeGenerated: stepTime,
          UserPrincipalName: upn,
          UserId: matchedUser ? matchedUser.id : 'user-017-fixed-id',
          IPAddress: step.actor || '203.0.113.50',
          ResultType: '0',
          ResultDescription: 'Success',
          AppDisplayName: step.details?.app || 'Office 365 Exchange Online',
          AppId: faker.string.uuid(),
          UserAgent: step.details?.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
          Location: step.details?.location || 'DE',
          LocationDetails: { countryOrRegion: step.details?.location || 'DE', city: 'Frankfurt' },
          DeviceDetail: { operatingSystem: 'Windows 11' },
          ConditionalAccessStatus: 'success',
          RiskDetail: step.details?.riskDetail || 'none',
          NetworkLocationDetails: step.details?.networkLocationDetails || []
        });
      } else if (step.action === 'tor_signin') {
        const upn = step.user || 'user017@contoso.test';
        const matchedUser = users.find(u => u.upn === upn);
        tableList.push({
          TimeGenerated: stepTime,
          UserPrincipalName: upn,
          UserId: matchedUser ? matchedUser.id : 'user-017-fixed-id',
          IPAddress: step.actor || '198.51.100.99',
          ResultType: '0',
          ResultDescription: 'Success',
          AppDisplayName: step.details?.app || 'SharePoint Online',
          AppId: faker.string.uuid(),
          UserAgent: 'Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0',
          Location: 'NL',
          LocationDetails: { countryOrRegion: 'NL', city: 'Amsterdam' },
          DeviceDetail: { operatingSystem: 'Windows 11' },
          ConditionalAccessStatus: 'success',
          RiskDetail: 'anonymousIp',
          NetworkLocationDetails: [{ networkNames: ['Tor'] }]
        });
      } else if (step.action === 'legacy_auth') {
        const upn = step.user || 'user022@contoso.test';
        const matchedUser = users.find(u => u.upn === upn);
        tableList.push({
          TimeGenerated: stepTime,
          UserPrincipalName: upn,
          UserId: matchedUser ? matchedUser.id : faker.string.uuid(),
          IPAddress: step.actor || '203.0.113.71',
          ResultType: '0',
          ResultDescription: 'Success',
          AppDisplayName: 'Office 365 Exchange Online IMAP',
          AppId: faker.string.uuid(),
          UserAgent: 'BAV2ROPC',
          Location: 'RU',
          LocationDetails: { countryOrRegion: 'RU', city: 'Moscow' },
          DeviceDetail: { operatingSystem: 'Unknown' },
          ConditionalAccessStatus: 'notApplied',
          RiskDetail: 'none',
          NetworkLocationDetails: []
        });
      } else if (step.action === 'brute_force') {
        const upn = step.user || 'user042@contoso.test';
        const matchedUser = users.find(u => u.upn === upn);
        const uid = matchedUser ? matchedUser.id : faker.string.uuid();
        const count = step.targets || 12;
        const baseMs = new Date(stepTime).getTime();
        for (let i = 0; i < count; i++) {
          tableList.push({
            TimeGenerated: new Date(baseMs + i * 20_000).toISOString(),
            UserPrincipalName: upn,
            UserId: uid,
            IPAddress: step.actor || '203.0.113.66',
            ResultType: '50126',
            ResultDescription: 'Error validating credentials due to invalid username or password.',
            AppDisplayName: 'Azure Portal',
            AppId: faker.string.uuid(),
            UserAgent: 'Python-requests/2.28.1',
            Location: 'DE',
            LocationDetails: { countryOrRegion: 'DE', city: 'Frankfurt' },
            DeviceDetail: { operatingSystem: 'Linux' },
            ConditionalAccessStatus: 'failure'
          });
        }
        tableList.push({
          TimeGenerated: new Date(baseMs + 15 * 60_000).toISOString(),
          UserPrincipalName: upn,
          UserId: uid,
          IPAddress: step.actor || '203.0.113.66',
          ResultType: '0',
          ResultDescription: 'Success',
          AppDisplayName: 'Office 365 Exchange Online',
          AppId: faker.string.uuid(),
          UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
          Location: 'DE',
          LocationDetails: { countryOrRegion: 'DE', city: 'Frankfurt' },
          DeviceDetail: { operatingSystem: 'Windows 11' },
          ConditionalAccessStatus: 'success'
        });
      } else if (step.action === 'mfa_fatigue') {
        const upn = step.user || 'user033@contoso.test';
        const matchedUser = users.find(u => u.upn === upn);
        const uid = matchedUser ? matchedUser.id : faker.string.uuid();
        const count = step.targets || 4;
        const baseMs = new Date(stepTime).getTime();
        for (let i = 0; i < count; i++) {
          tableList.push({
            TimeGenerated: new Date(baseMs + i * 60_000).toISOString(),
            UserPrincipalName: upn,
            UserId: uid,
            IPAddress: step.actor || '203.0.113.84',
            ResultType: '500121',
            ResultDescription: 'Authentication failed during strong authentication request.',
            AppDisplayName: 'Office 365 Exchange Online',
            AppId: faker.string.uuid(),
            UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
            Location: 'US',
            LocationDetails: { countryOrRegion: 'US', city: 'New York' },
            DeviceDetail: { operatingSystem: 'Windows 11' },
            ConditionalAccessStatus: 'failure'
          });
        }
        tableList.push({
          TimeGenerated: new Date(baseMs + 8 * 60_000).toISOString(),
          UserPrincipalName: upn,
          UserId: uid,
          IPAddress: step.actor || '203.0.113.84',
          ResultType: '0',
          ResultDescription: 'Success',
          AppDisplayName: 'Office 365 Exchange Online',
          AppId: faker.string.uuid(),
          UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
          Location: 'US',
          LocationDetails: { countryOrRegion: 'US', city: 'New York' },
          DeviceDetail: { operatingSystem: 'Windows 11' },
          ConditionalAccessStatus: 'success'
        });
      }
    } else if (step.table === 'DeviceProcessEvents') {
      tableList.push({
        Timestamp: stepTime,
        DeviceId: faker.string.uuid(),
        DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
        ActionType: 'ProcessCreated',
        FileName: step.process || 'powershell.exe',
        FolderPath: 'C:\\Windows\\System32',
        SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
        ProcessCommandLine: step.command || '',
        ProcessIntegrityLevel: 'High',
        ProcessTokenElevation: 'TokenElevationTypeFull',
        AccountName: (step.user || 'victim_user').split('@')[0],
        AccountDomain: 'CONTOSO',
        InitiatingProcessFileName: step.parent || 'explorer.exe',
        InitiatingProcessCommandLine: step.parent || 'explorer.exe',
        InitiatingProcessParentFileName: 'explorer.exe',
        InitiatingProcessAccountName: (step.user || 'victim_user').split('@')[0]
      });
    } else if (step.table === 'DeviceRegistryEvents') {
      tableList.push({
        Timestamp: stepTime,
        DeviceId: faker.string.uuid(),
        DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
        ActionType: 'RegistryValueSet',
        RegistryKey: step.details?.registryKey || 'HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        RegistryValueName: step.details?.registryValueName || 'Updater',
        RegistryValueData: step.details?.registryValueData || 'C:\\Users\\Public\\update.exe',
        PreviousRegistryValueData: '',
        InitiatingProcessFileName: 'powershell.exe',
        InitiatingProcessCommandLine: 'powershell.exe -enc ...',
        InitiatingProcessAccountName: (step.user || 'victim_user').split('@')[0]
      });
    } else if (step.table === 'CloudAppEvents') {
      if (step.action === 'new_inbox_rule') {
        tableList.push({
          Timestamp: stepTime,
          ActionType: 'New-InboxRule',
          Application: 'Microsoft Exchange Online',
          AccountDisplayName: 'Victim User',
          AccountId: step.user || 'user017@contoso.test',
          AccountType: 'Regular',
          IPAddress: step.actor || '203.0.113.50',
          CountryCode: 'DE',
          City: 'Frankfurt',
          UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
          ActivityType: 'New-InboxRule',
          ActivityObjects: ['InboxRule: AutoForward'],
          RawEventData: { Parameters: step.details?.ruleParameters || 'ForwardTo: attacker@evil.example' }
        });
      } else if (step.action === 'mass_download') {
        const count = step.targets || 60;
        for (let i = 0; i < count; i++) {
          tableList.push({
            Timestamp: stepTime,
            ActionType: 'FileDownloaded',
            Application: 'Microsoft SharePoint Online',
            AccountDisplayName: 'Admin User',
            AccountId: step.user || 'admin_user@contoso.test',
            AccountType: 'Admin',
            IPAddress: step.actor || '192.0.2.77',
            CountryCode: 'US',
            City: 'Dallas',
            UserAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
            ActivityType: 'FileDownloaded',
            ActivityObjects: [`https://contoso.sharepoint.test/sites/confidential/Doc_${i}.pdf`],
            RawEventData: { ClientIP: step.actor || '192.0.2.77', Operation: 'FileDownloaded' }
          });
        }
      }
    } else if (step.table === 'AuditLogs') {
      if (step.action === 'oauth_consent') {
        tableList.push({
          TimeGenerated: stepTime,
          Id: faker.string.uuid(),
          OperationName: 'Consent to application',
          Category: 'ApplicationManagement',
          Result: 'success',
          ResultDescription: 'Successfully consented to application',
          InitiatedBy: { user: { userPrincipalName: step.user || 'user017@contoso.test', ipAddress: step.actor || '203.0.113.50' } },
          TargetResources: [
            {
              id: faker.string.uuid(),
              displayName: step.details?.appName || 'MailSyncPro',
              modifiedProperties: [
                { displayName: 'ConsentContext.IsAdminConsent', newValue: 'False' },
                { displayName: 'ConsentAction.Permissions', newValue: 'Mail.ReadWrite offline_access Files.ReadWrite.All' }
              ]
            }
          ],
          AdditionalDetails: [{ key: 'User-Agent', value: 'Mozilla/5.0' }]
        });
      } else if (step.action === 'privileged_role') {
        tableList.push({
          TimeGenerated: stepTime,
          Id: faker.string.uuid(),
          OperationName: 'Add member to role',
          Category: 'RoleManagement',
          Result: 'success',
          ResultDescription: 'Added member to Global Administrator role',
          InitiatedBy: { user: { userPrincipalName: step.actor || 'admin01@contoso.test', ipAddress: '198.51.100.15' } },
          TargetResources: [
            {
              id: faker.string.uuid(),
              userPrincipalName: step.user || 'user017@contoso.test',
              modifiedProperties: [
                { displayName: 'Role.ObjectID', newValue: faker.string.uuid() },
                { displayName: 'Role.DisplayName', newValue: step.details?.roleName || 'Global Administrator' }
              ]
            }
          ],
          AdditionalDetails: []
        });
      }
    } else if (step.table === 'AzureActivity') {
      if (step.action === 'azure_deletion_burst') {
        const count = step.targets || 4;
        const baseMs = new Date(stepTime).getTime();
        for (let i = 0; i < count; i++) {
          tableList.push({
            TimeGenerated: new Date(baseMs + i * 120_000).toISOString(),
            OperationNameValue: 'Microsoft.Compute/virtualMachines/delete',
            ActivityStatusValue: 'Succeeded',
            Caller: step.user || 'admin_user@contoso.test',
            CallerIpAddress: step.actor || '192.0.2.77',
            ResourceGroup: 'rg-prod-finance',
            SubscriptionId: '00000000-0000-0000-0000-000000000001',
            ResourceId: `/subscriptions/0001/resourceGroups/rg-prod-finance/providers/Microsoft.Compute/virtualMachines/vm-0${i}`,
            CategoryValue: 'Administrative'
          });
        }
      }
    } else if (step.table === 'EmailAttachmentInfo') {
      tableList.push({
        Timestamp: stepTime,
        NetworkMessageId: faker.string.uuid(),
        SenderFromAddress: step.actor || 'billing@attacker.example',
        RecipientEmailAddress: step.user || 'user017@contoso.test',
        FileName: step.details?.fileName || 'Invoice_Q4_2026.iso',
        FileType: step.details?.fileType || 'iso',
        SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
        ThreatTypes: 'Phish',
        DetectionMethods: 'FileTypePolicy'
      });
    } else if (step.table === 'UrlClickEvents') {
      tableList.push({
        Timestamp: stepTime,
        AccountUpn: step.user || 'user017@contoso.test',
        IPAddress: step.actor || '198.51.100.27',
        Url: step.details?.url || 'https://login-contoso.attacker.example/auth',
        ClickType: 'WarningDismissed',
        ActionType: 'ClickAllowed',
        ThreatTypes: 'Phish',
        NetworkMessageId: faker.string.uuid()
      });
    } else if (step.table === 'DeviceLogonEvents') {
      if (step.action === 'rdp_fanout') {
        const count = step.targets || 5;
        const baseMs = new Date(stepTime).getTime();
        for (let i = 1; i <= count; i++) {
          tableList.push({
            Timestamp: new Date(baseMs + i * 90_000).toISOString(),
            DeviceId: faker.string.uuid(),
            DeviceName: `SRV-0${i}.corp.contoso.test`,
            ActionType: 'LogonSuccess',
            LogonType: 'RemoteInteractive',
            AccountName: (step.user || 'user017@contoso.test').split('@')[0],
            AccountDomain: 'CONTOSO',
            RemoteIP: step.actor || '198.51.100.25',
            RemoteDeviceName: 'WORKSTATION-017.corp.contoso.test',
            IsLocalAdmin: true
          });
        }
      }
    } else if (step.table === 'DeviceNetworkEvents') {
      if (step.action === 'c2_beaconing') {
        const count = step.targets || 18;
        const baseMs = new Date(stepTime).getTime();
        const creationTime = new Date(baseMs - 15_000).toISOString();
        const pid = 4412;
        for (let i = 0; i < count; i++) {
          tableList.push({
            Timestamp: new Date(baseMs + i * 60_000).toISOString(),
            DeviceId: 'ws01-device-id',
            DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
            ActionType: 'ConnectionSuccess',
            RemoteIP: step.details?.remoteIp || '203.0.113.88',
            RemotePort: step.details?.remotePort || 8443,
            RemoteUrl: 'https://cdn-updates.example',
            LocalIP: '198.51.100.15',
            LocalPort: 51000 + i,
            Protocol: 'Tcp',
            InitiatingProcessFileName: step.process || 'svchost_update.exe',
            InitiatingProcessId: pid,
            InitiatingProcessCreationTime: creationTime,
            InitiatingProcessCommandLine: 'C:\\Users\\Public\\svchost_update.exe',
            InitiatingProcessAccountName: (step.user || 'finance_user').split('@')[0]
          });
        }
      } else if (step.action === 'smb_fanout') {
        const count = step.targets || 6;
        const baseMs = new Date(stepTime).getTime();
        for (let i = 1; i <= count; i++) {
          tableList.push({
            Timestamp: new Date(baseMs + i * 15_000).toISOString(),
            DeviceId: 'ws01-device-id',
            DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
            ActionType: 'ConnectionSuccess',
            RemoteIP: `198.51.100.${100 + i}`,
            RemotePort: 445,
            RemoteUrl: '',
            LocalIP: '198.51.100.15',
            LocalPort: 52000 + i,
            Protocol: 'Tcp',
            InitiatingProcessFileName: step.process || 'powershell.exe',
            InitiatingProcessId: 3320,
            InitiatingProcessCreationTime: new Date(baseMs - 10_000).toISOString(),
            InitiatingProcessCommandLine: 'powershell.exe -NoP -c "101..106 | ForEach-Object { net use \\\\198.51.100.$_\\C$ }"',
            InitiatingProcessAccountName: (step.user || 'finance_user').split('@')[0]
          });
        }
      }
    } else if (step.table === 'DeviceEvents') {
      if (step.action === 'lsass_access') {
        tableList.push({
          Timestamp: stepTime,
          DeviceId: 'ws01-device-id',
          DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
          ActionType: 'OpenProcessApiCall',
          FileName: 'lsass.exe',
          FolderPath: 'C:\\Windows\\System32\\lsass.exe',
          AccountName: (step.user || 'finance_user').split('@')[0],
          InitiatingProcessFileName: step.process || 'procdump.exe',
          InitiatingProcessCommandLine: 'procdump.exe -ma lsass.exe C:\\Users\\Public\\lsass.dmp',
          AdditionalFields: { TargetProcessFileName: 'lsass.exe', DesiredAccess: '0x1FFFFF' }
        });
      } else if (step.action === 'event_log_cleared') {
        tableList.push({
          Timestamp: stepTime,
          DeviceId: 'ws01-device-id',
          DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
          ActionType: 'EventLogCleared',
          FileName: 'wevtutil.exe',
          FolderPath: 'C:\\Windows\\System32\\wevtutil.exe',
          AccountName: (step.user || 'finance_user').split('@')[0],
          InitiatingProcessFileName: 'wevtutil.exe',
          InitiatingProcessCommandLine: 'wevtutil.exe cl Security',
          AdditionalFields: { Channel: 'Security' }
        });
      } else if (step.action === 'service_installed') {
        tableList.push({
          Timestamp: stepTime,
          DeviceId: 'ws01-device-id',
          DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
          ActionType: 'ServiceInstalled',
          FileName: 'update.exe',
          FolderPath: 'C:\\Users\\Public\\update.exe',
          AccountName: 'SYSTEM',
          InitiatingProcessFileName: 'sc.exe',
          InitiatingProcessCommandLine: 'sc.exe create UpdaterSvc binPath= C:\\Users\\Public\\update.exe',
          AdditionalFields: { ServiceName: 'UpdaterSvc', ImagePath: 'C:\\Users\\Public\\update.exe' }
        });
      } else if (step.action === 'wmi_persistence') {
        tableList.push({
          Timestamp: stepTime,
          DeviceId: 'ws01-device-id',
          DeviceName: `${step.actor || 'WORKSTATION-01'}.corp.contoso.test`,
          ActionType: 'WmiEventConsumerCreated',
          FileName: 'powershell.exe',
          FolderPath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
          AccountName: (step.user || 'finance_user').split('@')[0],
          InitiatingProcessFileName: 'powershell.exe',
          InitiatingProcessCommandLine: 'powershell.exe -c Set-WmiInstance -Class CommandLineEventConsumer',
          AdditionalFields: { ConsumerName: 'UpdaterConsumer', FilterName: 'StartupFilter', Query: 'SELECT * FROM __InstanceCreationEvent' }
        });
      }
    } else if (step.table === 'DeviceFileEvents') {
      if (step.action === 'mass_file_rename') {
        const count = step.targets || 25;
        const baseMs = new Date(stepTime).getTime();
        for (let i = 0; i < count; i++) {
          tableList.push({
            Timestamp: new Date(baseMs + i * 2_000).toISOString(),
            DeviceId: 'dc01-device-id',
            DeviceName: `${step.actor || 'DC-SRV-01'}.corp.contoso.test`,
            ActionType: 'FileRenamed',
            FileName: `Quarterly_Report_${i}.docx.locked`,
            PreviousFileName: `Quarterly_Report_${i}.docx`,
            FolderPath: 'C:\\Shares\\Finance',
            SHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
            InitiatingProcessFileName: step.process || 'svchost_update.exe',
            InitiatingProcessId: 4412,
            InitiatingProcessSHA256: faker.string.hexadecimal({ length: 64, casing: 'lower', prefix: '' }),
            InitiatingProcessCommandLine: 'C:\\Users\\Public\\svchost_update.exe --encrypt',
            InitiatingProcessAccountName: (step.user || 'admin_user').split('@')[0]
          });
        }
      }
    }

    dataset.set(step.table, tableList);
  }

  // Sort each table chronologically
  for (const [table, events] of dataset.entries()) {
    const timeKey = (table === 'SigninLogs' || table === 'AuditLogs' || table === 'AzureActivity') ? 'TimeGenerated' : 'Timestamp';
    events.sort((a, b) => new Date(a[timeKey]).getTime() - new Date(b[timeKey]).getTime());
  }

  return dataset;
}

export function loadScenarioFromFile(filePath: string): ScenarioDefinition {
  const content = fs.readFileSync(filePath, 'utf8');
  return YAML.parse(content) as ScenarioDefinition;
}

