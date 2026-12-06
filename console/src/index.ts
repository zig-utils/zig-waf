export * from './api/client.ts'
export * from './lib/admin-settings.ts'
export * from './lib/audits.ts'
export * from './lib/auth.ts'
export * from './lib/bootstrap.ts'
export * from './lib/command-palette.ts'
export * from './lib/error-boundary.ts'
export * from './lib/events.ts'
export * from './lib/exclusions.ts'
export * from './lib/fleet.ts'
export * from './lib/navigation.ts'
export * from './lib/observability.ts'
export * from './lib/playground.ts'
export * from './lib/seclang.ts'
export * from './lib/theme.ts'

export const CONSOLE_PACKAGE_NAME = '@zig-utils/waf-console' as const
export const CONSOLE_VERSION = '0.1.0' as const

export const CONSOLE_COMPONENTS = {
  tokensCss: 'src/styles/tokens.css',
  appShell: 'src/components/shell/AppShell.stx',
  loginView: 'src/components/shell/LoginView.stx',
  bootstrapWizard: 'src/components/shell/BootstrapWizard.stx',
  commandPalette: 'src/components/shell/CommandPalette.stx',
  liveEventStream: 'src/components/events/LiveEventStream.stx',
  transactionDetail: 'src/components/events/TransactionDetail.stx',
  exclusionWizard: 'src/components/exclusions/ExclusionWizard.stx',
  blastRadiusPreview: 'src/components/exclusions/BlastRadiusPreview.stx',
  replayValidation: 'src/components/exclusions/ReplayValidation.stx',
  rulesetEditor: 'src/components/rulesets/RulesetEditor.stx',
  versionDiff: 'src/components/rulesets/VersionDiff.stx',
  rolloutProgress: 'src/components/rulesets/RolloutProgress.stx',
  fleetOverview: 'src/components/fleet/FleetOverview.stx',
  nodeDetail: 'src/components/fleet/NodeDetail.stx',
  enrollmentPanel: 'src/components/fleet/EnrollmentPanel.stx',
  auditSearch: 'src/components/audits/AuditSearch.stx',
  metricsDashboard: 'src/components/observability/MetricsDashboard.stx',
  alertsManager: 'src/components/observability/AlertsManager.stx',
  rulePlayground: 'src/components/playground/RulePlayground.stx',
  adminSettings: 'src/components/settings/AdminSettings.stx',
} as const
