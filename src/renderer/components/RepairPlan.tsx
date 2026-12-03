import type { RemediationAction, RiskLevel } from '../../shared/contracts';
import { EmptyState, InlineNotice, RiskBadge, SectionHeader, SeverityBadge } from './Common';
import { IconCheck, IconPlan } from './Icons';

interface RepairPlanProps {
  actions: RemediationAction[];
  selectedIds: string[];
  onToggle: (actionId: string) => void;
  onApprove: () => void;
}

const groups: { risk: RiskLevel; title: string; description: string }[] = [
  { risk: 'safe', title: 'Safe & supported', description: 'Read-only or low-impact supported Windows operations.' },
  { risk: 'reversible', title: 'Reversible changes', description: 'Changes that can generally be rolled back after a checkpoint.' },
  { risk: 'caution', title: 'Use caution', description: 'Changes that may affect active services or network configuration.' },
  { risk: 'advanced', title: 'Advanced', description: 'Optional actions with wider system impact. Never selected automatically.' },
  { risk: 'manual', title: 'Manual only', description: 'Guidance only; these actions cannot run automatically.' },
];

export default function RepairPlan({ actions, selectedIds, onToggle, onApprove }: RepairPlanProps) {
  const selected = actions.filter((action) => selectedIds.includes(action.id));
  const totalMinutes = selected.reduce((sum, action) => sum + action.estimatedDurationMinutes, 0);

  if (!actions.length) {
    return (
      <div className="view-stack">
        <SectionHeader
          eyebrow="Step 3"
          title="Repair plan"
          description="Recommended repairs appear here after a scan."
        />
        <EmptyState
          icon={<IconPlan width={22} height={22} />}
          title="No repair plan yet"
          description="Run a scan to correlate evidence and generate safe, supported repair options."
        />
      </div>
    );
  }

  return (
    <div className="view-stack">
      <SectionHeader
        eyebrow="Step 3 · Plan"
        title="Review proposed repairs"
        description="Every action is opt-in. Risk, expected effect, restart needs, and verification are shown before approval."
      />
      <InlineNotice tone="info">
        <strong>Nothing has changed.</strong> Select only the actions you want to run, then review the approval confirmation.
      </InlineNotice>
      <div className="plan-groups">
        {groups.map((group) => {
          const groupActions = actions.filter((action) => action.risk === group.risk);
          if (!groupActions.length) return null;
          return (
            <section className="panel plan-group" key={group.risk}>
              <div className="panel-heading">
                <div>
                  <h3>{group.title}</h3>
                  <p>{group.description}</p>
                </div>
                <RiskBadge risk={group.risk} />
              </div>
              <div className="action-list">
                {groupActions.map((action) => {
                  const checked = selectedIds.includes(action.id);
                  return (
                    <label className={`action-card ${checked ? 'selected' : ''}`} key={action.id}>
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => onToggle(action.id)}
                        disabled={action.risk === 'manual'}
                      />
                      <span className="custom-check" aria-hidden="true">
                        <IconCheck width={13} height={13} />
                      </span>
                      <div className="action-content">
                        <div className="action-title">
                          <h4>{action.title}</h4>
                          <SeverityBadge severity={action.severity} />
                        </div>
                        <p>{action.description}</p>
                        <dl className="action-facts">
                          <div>
                            <dt>Duration</dt>
                            <dd className="mono">~{action.estimatedDurationMinutes} min</dd>
                          </div>
                          <div>
                            <dt>Restart</dt>
                            <dd>{action.requiresRestart ? 'Required' : 'Not required'}</dd>
                          </div>
                          <div>
                            <dt>Elevation</dt>
                            <dd>{action.requiresElevation ? 'Administrator prompt' : 'Not required'}</dd>
                          </div>
                          <div>
                            <dt>Rollback</dt>
                            <dd>{action.rollbackAvailable ? 'Available' : 'Not available'}</dd>
                          </div>
                        </dl>
                        <p className="verification-copy">
                          <strong>Verification:</strong> {action.verificationDescription}
                        </p>
                      </div>
                    </label>
                  );
                })}
              </div>
            </section>
          );
        })}
      </div>
      <section className="approval-bar" aria-label="Repair approval summary">
        <div>
          <strong>
            {selected.length} {selected.length === 1 ? 'action' : 'actions'} selected
          </strong>
          <span className="mono">Estimated time: {totalMinutes} minutes</span>
        </div>
        <button className="button primary large" disabled={!selected.length} onClick={onApprove}>
          Review and approve
        </button>
      </section>
    </div>
  );
}
