import { Fragment, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowUpRight,
  Bot,
  ChevronRight,
  CloudCog,
  Fingerprint,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { Badge } from '../../components/ui';
import { agentById, identityById, models, nodeById } from '../../data';
import type { GatewayRoute } from '../../types';
import { cx } from '../../lib/format';
import { orderedPolicies } from './assetUtils';

interface FlowStep {
  key: string;
  label: string;
  icon: ReactNode;
  title: string;
  sub: string;
  foot: ReactNode;
}

/**
 * Ordered request-path visual for a gateway route:
 * Agent → Identity → Policy chain → Gateway node → Upstream model/provider.
 * Rendered on the Gateway & Routes page and inside the route drawer.
 */
export function RouteFlow({ route, compact = false }: { route: GatewayRoute; compact?: boolean }) {
  const agent = agentById.get(route.agentId);
  const identity = agent ? identityById.get(agent.identityId) : undefined;
  const node = nodeById.get(route.nodeId);
  const model = models.find((item) => item.id === route.modelId);
  const policies = orderedPolicies(route.policyIds);

  const actionCounts = policies.reduce<Record<'allow' | 'deny' | 'redact' | 'approval', number>>(
    (counts, policy) => {
      counts[policy.action] += 1;
      return counts;
    },
    { allow: 0, deny: 0, redact: 0, approval: 0 },
  );
  const actionSummary = (['deny', 'allow', 'redact', 'approval'] as const)
    .filter((action) => actionCounts[action] > 0)
    .map((action) => `${actionCounts[action]} ${action}`)
    .join(' · ');

  const steps: FlowStep[] = [
    {
      key: 'agent',
      label: 'Agent',
      icon: <Bot size={15} />,
      title: agent?.name ?? 'Unmapped agent',
      sub: agent ? agent.id : route.agentId,
      foot: agent ? (
        <Link
          to={`/agents/${agent.id}`}
          className="asset-flow__link"
          aria-label={`Open agent ${agent.name}`}
        >
          Open agent <ArrowUpRight size={10} aria-hidden="true" />
        </Link>
      ) : (
        <span className="asset-flow__muted">No agent mapping</span>
      ),
    },
    {
      key: 'identity',
      label: 'Identity',
      icon: <Fingerprint size={15} />,
      title: identity?.displayName ?? 'Unattested workload',
      sub: identity ? identity.id : 'No identity binding',
      foot: identity ? (
        <Link
          to={`/identity?focus=${identity.id}`}
          className="asset-flow__link"
          aria-label={`View identity ${identity.displayName}`}
        >
          View identity <ArrowUpRight size={10} aria-hidden="true" />
        </Link>
      ) : (
        <span className="asset-flow__muted">No identity binding</span>
      ),
    },
    {
      key: 'policy',
      label: 'Policy chain',
      icon: <ShieldCheck size={15} />,
      title: `${policies.length} ${policies.length === 1 ? 'policy' : 'policies'}`,
      sub: policies.length > 0 ? actionSummary : 'No policies bound',
      foot: (
        <>
          {actionCounts.approval > 0 && (
            <Badge tone="violet" size="sm">
              Approval gate
            </Badge>
          )}
          <Link to="/policies" className="asset-flow__link" aria-label="View security policies">
            View policies <ArrowUpRight size={10} aria-hidden="true" />
          </Link>
        </>
      ),
    },
    {
      key: 'node',
      label: 'Gateway node',
      icon: <Server size={15} />,
      title: node?.name ?? 'Unassigned node',
      sub: node ? `${node.city} · ${node.region}` : 'No gateway node mapped',
      foot: node ? (
        <>
          {node.status === 'degraded' && (
            <Badge tone="warning" size="sm" dot>
              Degraded
            </Badge>
          )}
          <Link
            to={`/gateway-nodes?focus=${node.id}`}
            className="asset-flow__link"
            aria-label={`Open gateway node ${node.name}`}
          >
            Open node <ArrowUpRight size={10} aria-hidden="true" />
          </Link>
        </>
      ) : (
        <span className="asset-flow__muted">No node mapping</span>
      ),
    },
    {
      key: 'upstream',
      label: 'Upstream',
      icon: <CloudCog size={15} />,
      title: model?.name ?? route.upstream,
      sub: route.upstream,
      foot: (
        <Link
          to={`/models?focus=${route.modelId}`}
          className="asset-flow__link"
          aria-label={`Open model ${model?.name ?? route.modelId}`}
        >
          Open model <ArrowUpRight size={10} aria-hidden="true" />
        </Link>
      ),
    },
  ];

  return (
    <ol
      className={cx('asset-flow', compact && 'asset-flow--compact')}
      aria-label={`Request path for ${route.name}: agent, identity, policy chain, gateway node and upstream provider`}
    >
      {steps.map((step, index) => (
        <Fragment key={step.key}>
          {index > 0 && (
            <li className="asset-flow__connector" aria-hidden="true">
              <span className="asset-flow__connector-line" />
              <ChevronRight size={13} />
              <span className="asset-flow__connector-line" />
            </li>
          )}
          <li className={cx('asset-flow__step', `asset-flow__step--${step.key}`)}>
            <span className="asset-flow__head">
              <span className="asset-flow__index" aria-hidden="true">
                0{index + 1}
              </span>
              <span className="asset-flow__icon" aria-hidden="true">
                {step.icon}
              </span>
              <span className="asset-flow__label">{step.label}</span>
            </span>
            <span className="asset-flow__title">{step.title}</span>
            <span className="asset-flow__sub">{step.sub}</span>
            <span className="asset-flow__foot">{step.foot}</span>
          </li>
        </Fragment>
      ))}
    </ol>
  );
}
