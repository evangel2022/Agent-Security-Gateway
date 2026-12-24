import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Bot,
  CornerDownLeft,
  FileSearch,
  Search,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Wrench,
  X,
} from 'lucide-react';
import { ALL_NAV_ITEMS, NAV_GROUPS } from '../../config/navigation';
import { agents, incidents, policies, threats, tools } from '../../data';
import { cx, formatConfidence, formatDateTime } from '../../lib/format';

interface PaletteResult {
  id: string;
  group: string;
  title: string;
  subtitle: string;
  meta: string;
  href: string;
  icon: ReactNode;
}

export function CommandPalette({ onClose }: { onClose: () => void }) {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const results = useMemo<PaletteResult[]>(() => {
    const q = query.trim().toLowerCase();
    const matches = (...values: Array<string | undefined>) => !q || values.some((value) => value?.toLowerCase().includes(q));

    if (!q) {
      const priorityIncidents = incidents
        .filter((incident) => incident.severity === 'critical')
        .slice(0, 2)
        .map<PaletteResult>((incident) => ({
          id: `incident-${incident.id}`,
          group: 'Priority cases',
          title: incident.title,
          subtitle: `${incident.id.toUpperCase()} · ${incident.owner} · ${incident.status}`,
          meta: 'Incident',
          href: `/incidents/${incident.id}`,
          icon: <Siren size={15} />,
        }));
      return [
        ...NAV_GROUPS.flatMap((group) =>
          group.items.map<PaletteResult>((item) => {
            const Icon = item.icon;
            return {
              id: `nav-${item.path}`,
              group: 'Navigate',
              title: item.label,
              subtitle: item.description,
              meta: group.label,
              href: item.path,
              icon: <Icon size={15} />,
            };
          }),
        ),
        ...priorityIncidents,
      ];
    }

    const pageResults = ALL_NAV_ITEMS.filter((item) => matches(item.label, item.description, item.path)).map<PaletteResult>((item) => {
      const Icon = item.icon;
      return {
        id: `nav-${item.path}`,
        group: 'Navigate',
        title: item.label,
        subtitle: item.description,
        meta: 'Page',
        href: item.path,
        icon: <Icon size={15} />,
      };
    });

    const agentResults = agents
      .filter((agent) => matches(agent.name, agent.id, agent.owner.name, agent.owner.team, agent.framework, agent.modelProvider))
      .slice(0, 4)
      .map<PaletteResult>((agent) => ({
        id: `agent-${agent.id}`,
        group: 'Agents',
        title: agent.name,
        subtitle: `${agent.owner.team} · ${agent.framework} · ${agent.riskLevel} risk`,
        meta: agent.id,
        href: `/agents/${agent.id}`,
        icon: <Bot size={15} />,
      }));

    const threatResults = threats
      .filter((threat) =>
        matches(threat.id, threat.title, threat.attackType, threat.agentId, threat.traceId, threat.severity, threat.enforcementResult),
      )
      .slice(0, 4)
      .map<PaletteResult>((threat) => ({
        id: `threat-${threat.id}`,
        group: 'Threats',
        title: threat.title,
        subtitle: `${threat.attackType} · ${formatConfidence(threat.confidence)} confidence · ${threat.severity}`,
        meta: threat.id,
        href: `/threats?focus=${threat.id}`,
        icon: <ShieldAlert size={15} />,
      }));

    const incidentResults = incidents
      .filter((incident) => matches(incident.id, incident.title, incident.owner, incident.severity, incident.status, ...incident.threatIds))
      .slice(0, 4)
      .map<PaletteResult>((incident) => ({
        id: `incident-${incident.id}`,
        group: 'Incidents',
        title: incident.title,
        subtitle: `${incident.owner} · ${incident.status} · ${formatDateTime(incident.createdAt)}`,
        meta: incident.id,
        href: `/incidents/${incident.id}`,
        icon: <Siren size={15} />,
      }));

    const policyResults = policies
      .filter((policy) => matches(policy.id, policy.name, policy.category, policy.owner, policy.action, policy.description))
      .slice(0, 4)
      .map<PaletteResult>((policy) => ({
        id: `policy-${policy.id}`,
        group: 'Policies',
        title: policy.name,
        subtitle: `${policy.category} · priority ${policy.priority} · ${policy.version}`,
        meta: policy.id,
        href: `/policies?focus=${policy.id}`,
        icon: <ShieldCheck size={15} />,
      }));

    const toolResults = tools
      .filter((tool) => matches(tool.id, tool.name, tool.server, tool.description, tool.owner))
      .slice(0, 4)
      .map<PaletteResult>((tool) => ({
        id: `tool-${tool.id}`,
        group: 'Tools',
        title: tool.name,
        subtitle: `${tool.server} · ${tool.type} · ${tool.riskLevel} risk`,
        meta: tool.id,
        href: `/tools?focus=${tool.id}`,
        icon: <Wrench size={15} />,
      }));

    return [
      ...pageResults,
      ...agentResults,
      ...threatResults,
      ...incidentResults,
      ...policyResults,
      ...toolResults,
    ];
  }, [query]);

  const active = results.length === 0 ? -1 : Math.min(activeIndex, results.length - 1);

  function openResult(result: PaletteResult) {
    navigate(result.href);
    onClose();
  }

  function handleKeyDown(event: ReactKeyboardEvent) {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActiveIndex((index) => (results.length === 0 ? 0 : (Math.min(index, results.length - 1) + 1) % results.length));
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActiveIndex((index) => (results.length === 0 ? 0 : (Math.min(index, results.length - 1) - 1 + results.length) % results.length));
    } else if (event.key === 'Enter' && active >= 0) {
      event.preventDefault();
      openResult(results[active]);
    } else if (event.key === 'Escape') {
      event.preventDefault();
      onClose();
    }
  }

  return createPortal(
    <div
      className="command-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="command-palette" role="dialog" aria-modal="true" aria-label="Global search" onKeyDown={handleKeyDown}>
        <div className="command-palette__search">
          <Search size={17} className="command-palette__search-icon" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls="command-results"
            aria-autocomplete="list"
            aria-label="Search agents, threats, policies and pages"
            placeholder="Search agents, threats, incidents, policies, tools…"
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActiveIndex(0);
            }}
            autoComplete="off"
            spellCheck={false}
          />
          <span className="command-palette__esc">
            <button type="button" className="icon-btn" aria-label="Close global search" onClick={onClose}>
              <X size={16} />
            </button>
          </span>
        </div>

        <div className="command-palette__context">
          <span className="command-palette__context-label">
            {query.trim() ? 'Search results' : 'Jump to a page or priority case'}
          </span>
          <span className="command-palette__context-count">
            {results.length} {results.length === 1 ? 'result' : 'results'}
          </span>
        </div>

        <div className="command-palette__results" id="command-results" role="listbox" aria-label="Search results">
          {results.length === 0 ? (
            <div className="command-empty">
              <div className="command-empty__icon">
                <FileSearch size={22} />
              </div>
              <p className="command-empty__title">No matches for “{query.trim()}”</p>
              <p className="command-empty__text">
                Try an agent name, a threat title, an incident ID, or a policy category. Results are searched from live gateway
                records and the configured demo registry.
              </p>
            </div>
          ) : (
            results.map((result, index) => {
              const showGroup = index === 0 || results[index - 1].group !== result.group;
              const isActive = index === active;
              return (
                <div key={result.id}>
                  {showGroup && (
                    <p className="command-group" aria-hidden="true">
                      {result.group}
                    </p>
                  )}
                  <button
                    type="button"
                    role="option"
                    aria-selected={isActive}
                    className={cx('command-result', isActive && 'is-active')}
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => openResult(result)}
                  >
                    <span className="command-result__icon" aria-hidden="true">
                      {result.icon}
                    </span>
                    <span className="command-result__copy">
                      <span className="command-result__title">{result.title}</span>
                      <span className="command-result__subtitle">{result.subtitle}</span>
                    </span>
                    <span className="command-result__meta">
                      <span className="mono">{result.meta}</span>
                      <ArrowRight size={13} className="command-result__arrow" aria-hidden="true" />
                    </span>
                  </button>
                </div>
              );
            })
          )}
        </div>

        <div className="command-palette__footer">
          <div className="command-palette__hints">
            <span>
              <span className="kbd">↑</span>
              <span className="kbd">↓</span> Navigate
            </span>
            <span>
              <span className="kbd">
                <CornerDownLeft size={10} />
              </span>{' '}
              Open
            </span>
            <span>
              <span className="kbd">Esc</span> Close
            </span>
          </div>
          <span className="command-palette__demo">
            <Activity size={11} aria-hidden="true" /> Live local records + DEMO REGISTRY assets
          </span>
        </div>
      </div>
    </div>,
    document.body,
  );
}
