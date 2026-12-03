import type { Finding, RemediationAction } from '../../shared/contracts';
import { ConfidenceBadge, EmptyState, RiskBadge, SeverityBadge } from './Common';
import { IconActivity, IconFindings } from './Icons';

interface FindingDetailsProps {
  finding?: Finding | undefined;
  actions: RemediationAction[];
  onOpenPlan: () => void;
}

export default function FindingDetails({ finding, actions, onOpenPlan }: FindingDetailsProps) {
  if (!finding) {
    return (
      <EmptyState
        icon={<IconFindings width={22} height={22} />}
        title="Select a finding"
        description="Choose an item from the findings list to inspect its evidence, impact, and recommended next step."
      />
    );
  }
  const related = actions.filter(
    (action) => finding.actionIds.includes(action.id) || action.findingIds.includes(finding.id),
  );

  return (
    <article className="finding-detail" aria-labelledby="finding-title">
      <div className="finding-detail-head">
        <div className="badge-row">
          <SeverityBadge severity={finding.severity} />
          <ConfidenceBadge confidence={finding.confidence} />
          <span className="category-chip">{finding.category}</span>
        </div>
        <h2 id="finding-title">{finding.title}</h2>
        <p>{finding.summary}</p>
      </div>
      <section className="detail-block">
        <h3>Why this matters</h3>
        <p>{finding.impact}</p>
      </section>
      <section className="detail-block">
        <h3>Evidence</h3>
        {finding.evidence.length ? (
          <div className="evidence-list">
            {finding.evidence.map((evidence, index) => (
              <div className="evidence-item" key={`${evidence.source}-${index}`}>
                <div className="evidence-source">
                  <span aria-hidden="true">
                    <IconActivity width={14} height={14} />
                  </span>
                  <strong>{evidence.source}</strong>
                  <time className="mono">{new Date(evidence.collectedAt).toLocaleString()}</time>
                </div>
                <dl>
                  <div>
                    <dt>Observed</dt>
                    <dd>{evidence.observed}</dd>
                  </div>
                  <div>
                    <dt>Interpretation</dt>
                    <dd>{evidence.interpretation}</dd>
                  </div>
                </dl>
                {evidence.facts && Object.keys(evidence.facts).length > 0 && (
                  <div className="fact-chips">
                    {Object.entries(evidence.facts)
                      .filter(([, val]) => val !== '')
                      .slice(0, 6)
                      .map(([key, val]) => (
                        <span className="fact-chip mono" key={key}>
                          {key}={val}
                        </span>
                      ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        ) : (
          <p className="muted">No machine-readable evidence was attached to this finding.</p>
        )}
      </section>
      <section className="detail-block recommendation-block">
        <h3>Recommended approach</h3>
        <p>{finding.recommendation}</p>
        {related.length ? (
          <div className="related-actions">
            {related.map((action) => (
              <div className="related-action" key={action.id}>
                <div>
                  <strong>{action.title}</strong>
                  <span>{action.description}</span>
                </div>
                <RiskBadge risk={action.risk} />
              </div>
            ))}
          </div>
        ) : (
          <p className="manual-note">
            This item needs manual review. Windows System Doctor will not apply an unverified fix.
          </p>
        )}
        {related.length > 0 && (
          <button className="button secondary" onClick={onOpenPlan}>
            Open repair plan
          </button>
        )}
      </section>
    </article>
  );
}
