export type BootstrapStepId = 'health' | 'identity' | 'enrollment' | 'baseline'

export interface BootstrapStep {
  id: BootstrapStepId
  title: string
  description: string
  completed: boolean
}

export interface BootstrapWizardState {
  currentIndex: number
  steps: BootstrapStep[]
  controlPlaneHealthy: boolean
  authMode: 'local' | 'oidc'
  adminEmail: string
  oidcIssuer: string
  enrollmentLabel: string
  enrollmentTokenIssued: boolean
  baselinePolicyName: string
}

export function createBootstrapState(): BootstrapWizardState {
  return {
    currentIndex: 0,
    steps: [
      {
        id: 'health',
        title: 'Verify control plane',
        description: 'Confirm /api/v1/health responds and storage is ready.',
        completed: false,
      },
      {
        id: 'identity',
        title: 'Configure operator access',
        description: 'Choose local administrator credentials or an OIDC identity provider.',
        completed: false,
      },
      {
        id: 'enrollment',
        title: 'Issue first enrollment token',
        description: 'Mint a bounded, labeled enrollment token for your initial edge node.',
        completed: false,
      },
      {
        id: 'baseline',
        title: 'Confirm baseline policy',
        description: 'Review initial detection-only CRS policy before onboarding traffic.',
        completed: false,
      },
    ],
    controlPlaneHealthy: false,
    authMode: 'local',
    adminEmail: '',
    oidcIssuer: '',
    enrollmentLabel: 'edge-bootstrap-1',
    enrollmentTokenIssued: false,
    baselinePolicyName: 'crs-default',
  }
}

export function validateBootstrapStep(state: BootstrapWizardState): string | null {
  const step = state.steps[state.currentIndex]
  if (!step) return 'Invalid onboarding step.'

  switch (step.id) {
    case 'health':
      return state.controlPlaneHealthy ? null : 'Verify control-plane health before continuing.'
    case 'identity':
      if (state.authMode === 'local') {
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(state.adminEmail.trim())) {
          return 'Enter a valid administrator email address.'
        }
        return null
      }
      if (!state.oidcIssuer.trim().startsWith('https://')) {
        return 'OIDC issuer URL must begin with https://.'
      }
      return null
    case 'enrollment':
      if (!/^[a-zA-Z0-9._-]{3,64}$/.test(state.enrollmentLabel.trim())) {
        return 'Enrollment token label must be 3 to 64 alphanumeric, dot, dash, or underscore characters.'
      }
      return null
    case 'baseline':
      if (!state.baselinePolicyName.trim()) {
        return 'Select or name a baseline policy bundle.'
      }
      return null
  }
}

export function advanceBootstrapWizard(state: BootstrapWizardState): {
  next: BootstrapWizardState
  error: string | null
  finished: boolean
} {
  const error = validateBootstrapStep(state)
  if (error) {
    return { next: state, error, finished: false }
  }
  const updatedSteps = state.steps.map((s, idx) =>
    idx === state.currentIndex ? { ...s, completed: true } : s,
  )
  const isLast = state.currentIndex >= state.steps.length - 1
  return {
    next: {
      ...state,
      steps: updatedSteps,
      currentIndex: isLast ? state.currentIndex : state.currentIndex + 1,
    },
    error: null,
    finished: isLast,
  }
}

export function retreatBootstrapWizard(state: BootstrapWizardState): BootstrapWizardState {
  return {
    ...state,
    currentIndex: Math.max(0, state.currentIndex - 1),
  }
}
