'use client';

import { Suspense, useEffect, useState, useMemo } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import {
  Grid3X3,
  Search,
  ExternalLink,
  Shield,
  Terminal,
  Activity,
  ChevronRight,
  RefreshCw,
  Layers,
  CheckCircle2,
  Radio,
  Info,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { useDashboardStore } from '@/lib/store';
import { api } from '@/lib/api';
import { TAXONOMY_REGISTRY, getTechniqueInfo } from '@/lib/mitre';

function MitreInvestigationPageContent() {
  const searchParams = useSearchParams();
  // No technique in the URL: select the most-observed technique once counts load (not a fixed id).
  const initialTechnique = searchParams.get('technique') || '';

  const { mitreTechniques, fetchMitreTechniques } = useDashboardStore();
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedTechniqueId, setSelectedTechniqueId] = useState<string>(initialTechnique);
  const [techniqueSessions, setTechniqueSessions] = useState<any[]>([]);
  const [loadingTechniqueSessions, setLoadingTechniqueSessions] = useState(false);
  const [techniqueSessionsError, setTechniqueSessionsError] = useState<string | null>(null);

  useEffect(() => {
    fetchMitreTechniques();
  }, [fetchMitreTechniques]);

  useEffect(() => {
    if (!selectedTechniqueId) return;
    let isCancelled = false;
    setLoadingTechniqueSessions(true);
    setTechniqueSessionsError(null);
    api.getMitreTechniqueSessions(selectedTechniqueId, 15)
      .then((data) => {
        if (!isCancelled) {
          setTechniqueSessions(Array.isArray(data) ? data : []);
          setLoadingTechniqueSessions(false);
        }
      })
      .catch((err) => {
        if (!isCancelled) {
          setTechniqueSessions([]);
          setTechniqueSessionsError(err instanceof Error ? err.message : 'request failed');
          setLoadingTechniqueSessions(false);
        }
      });
    return () => {
      isCancelled = true;
    };
  }, [selectedTechniqueId]);

  const techniquesList = useMemo(() => {
    const raw = mitreTechniques || [];
    // Ensure all known CloudDecept techniques are available even if count is 0
    const map = new Map<string, number>();
    Object.keys(TAXONOMY_REGISTRY).forEach(k => map.set(k, 0));
    raw.forEach(r => map.set(r.technique, r.count));

    return Array.from(map.entries()).map(([technique, count]) => {
      const info = getTechniqueInfo(technique);
      return {
        id: technique,
        name: info.name,
        tactic: info.tactic,
        description: info.description,
        count,
        commonCommands: info.commonCommands || [],
        isCustom: info.isCustom,
        closestOfficial: info.closestOfficial,
      };
    });
  }, [mitreTechniques]);

  const filteredTechniques = useMemo(() => {
    const q = searchQuery.toLowerCase();
    return techniquesList.filter((t) =>
      !q ||
      t.id.toLowerCase().includes(q) ||
      t.name.toLowerCase().includes(q) ||
      t.tactic.toLowerCase().includes(q)
    );
  }, [techniquesList, searchQuery]);

  // Default selection: the technique with the most recorded observations (ties: list order).
  useEffect(() => {
    if (selectedTechniqueId || techniquesList.length === 0) return;
    const top = techniquesList.reduce((best, t) => (t.count > best.count ? t : best), techniquesList[0]);
    setSelectedTechniqueId(top.id);
  }, [selectedTechniqueId, techniquesList]);

  const selectedTechnique = useMemo(() => {
    return techniquesList.find((t) => t.id === selectedTechniqueId) || techniquesList[0];
  }, [techniquesList, selectedTechniqueId]);

  // Only sessions the backend maps to this technique are listed. There is no heuristic
  // fallback: an unrelated session must never appear as evidence of a technique.
  const displayHistoricalSessions = techniqueSessions;

  return (
    <div className="space-y-6 pb-12">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-3 border-b border-cyan-500/15">
        <div>
          <h1 className="text-lg sm:text-xl font-semibold text-white flex items-center gap-2.5">
            <Grid3X3 className="w-5 h-5 text-slate-400" />
            <span>MITRE ATT&CK</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Techniques mapped from recorded commands. Counts are all-time; the header time window does not apply to this page.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => {
              fetchMitreTechniques();
              if (selectedTechniqueId) {
                setLoadingTechniqueSessions(true);
                setTechniqueSessionsError(null);
                api.getMitreTechniqueSessions(selectedTechniqueId, 15)
                  .then((d) => { setTechniqueSessions(d); setLoadingTechniqueSessions(false); })
                  .catch((err) => { setTechniqueSessions([]); setTechniqueSessionsError(err instanceof Error ? err.message : 'request failed'); setLoadingTechniqueSessions(false); });
              }
            }}
            className="p-2 rounded-lg bg-[#0e1422] border border-cyan-500/25 text-slate-300 hover:text-cyan-300"
            title="Refresh MITRE telemetry"
          >
            <RefreshCw className="w-4 h-4 text-cyan-400" />
          </button>
        </div>
      </div>

      {/* Main Split Matrix View */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Technique Registry */}
        <div className="lg:col-span-5 space-y-3">
          <div className="p-3 bg-[#0e1422] rounded-xl border border-cyan-500/20 space-y-2">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-cyan-400/60" />
              <input
                type="search"
                placeholder="Search technique ID, tactic, or name..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg bg-[#0b1019] border border-cyan-500/25 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div className="text-[10px] text-slate-400 flex items-center justify-between px-1">
              <span>IDENTIFIED TECHNIQUES</span>
              <span className="text-cyan-300 font-bold">{filteredTechniques.length} Mapped</span>
            </div>
          </div>

          <div className="space-y-2 max-h-[680px] overflow-y-auto scrollbar-thin pr-1">
            {filteredTechniques.map((tech) => {
              const isSelected = tech.id === selectedTechniqueId;
              const isT1110 = tech.id === 'T1110';
              return (
                <div
                  key={tech.id}
                  onClick={() => setSelectedTechniqueId(tech.id)}
                  className={cn(
                    'p-3.5 rounded-xl border cursor-pointer transition-all',
                    isSelected
                      ? 'bg-cyan-950/40 border-cyan-400 shadow-md'
                      : 'bg-[#0e1422] border-cyan-500/15 hover:border-cyan-500/30'
                  )}
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-1.5">
                      <span className={cn(
                        'px-1.5 py-0.5 rounded text-[10px] font-bold border',
                        tech.isCustom
                          ? 'bg-amber-950/70 text-amber-300 border-amber-500/40'
                          : 'bg-cyan-900/40 text-cyan-300 border border-cyan-500/30'
                      )}>
                        {tech.id}
                      </span>
                      {tech.isCustom && (
                        <span className="px-1 py-0.2 rounded text-[8px] font-bold bg-amber-900/50 text-amber-200 border border-amber-500/30">
                          CUSTOM
                        </span>
                      )}
                      {isT1110 && (
                        <span className="px-1 py-0.2 rounded text-[8px] font-bold bg-cyan-900/60 text-cyan-200 border border-cyan-500/30">
                          INGRESS AUTH
                        </span>
                      )}
                      <span className="text-xs font-bold text-white tracking-wide">{tech.name}</span>
                    </div>
                    <span className="text-[10px] font-bold text-slate-400">
                      {tech.count} Observations
                    </span>
                  </div>

                  <div className="flex items-center justify-between text-[10px] text-slate-400 mt-2">
                    <span className="text-slate-400 uppercase tracking-wider">{tech.tactic}</span>
                    <ChevronRight className={cn('w-3.5 h-3.5', isSelected ? 'text-cyan-400' : 'text-slate-600')} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Technique Deep Dive */}
        <div className="lg:col-span-7 space-y-4">
          {selectedTechnique ? (
            <div className="space-y-4">
              {/* Header Box */}
              <div className="p-4 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <span className={cn(
                      'px-2.5 py-1 rounded-lg text-xs font-bold border',
                      selectedTechnique.isCustom
                        ? 'bg-amber-950/70 text-amber-300 border-amber-500/40'
                        : 'bg-cyan-500/20 text-cyan-300 border border-cyan-400/40'
                    )}>
                      {selectedTechnique.id}
                    </span>
                    <h2 className="text-base font-bold text-white tracking-wide uppercase">
                      {selectedTechnique.name}
                    </h2>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {selectedTechnique.isCustom && (
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-900 text-amber-200 border border-amber-500/40 uppercase">
                        CUSTOM TAXONOMY
                      </span>
                    )}
                    <span className="px-2.5 py-0.5 rounded text-xs font-bold bg-[#0b1019] text-slate-300 border border-slate-700">
                      {selectedTechnique.tactic.toUpperCase()}
                    </span>
                  </div>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed pt-1">
                  {selectedTechnique.description}
                </p>

                {selectedTechnique.isCustom && selectedTechnique.closestOfficial && (
                  <div className="p-2.5 rounded-lg bg-amber-950/30 border border-amber-500/30 text-xs text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-1.5">
                    <span className="text-[11px] text-slate-400">Closest Official MITRE ATT&CK Mapping:</span>
                    <span className="font-mono font-bold text-cyan-300 bg-black/40 px-2 py-0.5 rounded border border-cyan-500/30 text-[11px]">
                      {selectedTechnique.closestOfficial}
                    </span>
                  </div>
                )}

                {/* Explicit T1110 Guidance Notice */}
                {selectedTechnique.id === 'T1110' && (
                  <div className="p-3.5 rounded-lg bg-cyan-950/40 border border-cyan-500/40 text-xs text-cyan-200 space-y-1.5">
                    <div className="flex items-center gap-2 font-bold text-cyan-300">
                      <Shield className="w-4 h-4 text-cyan-400" />
                      <span>AUTHENTICATION-LAYER BRUTE FORCE (T1110)</span>
                    </div>
                    <p className="text-[11px] text-slate-300 leading-relaxed">
                      Authentication-layer credential activity is recorded in{' '}
                      <Link href="/auth" className="text-cyan-300 underline font-bold hover:text-cyan-200">
                        Authentication & Credential Forensics (/auth)
                      </Link>.{' '}
                      Raw authentication telemetry includes ingestion replay/retry duplication and should not be interpreted as unique brute-force attempts.
                      Command-derived execution shows 0 because interactive shell commands were not executed prior to login authentication.
                    </p>
                  </div>
                )}

                <div className="grid grid-cols-2 gap-3 pt-2">
                  <div className="p-2.5 rounded-lg bg-[#0b1019] border border-cyan-500/15">
                    <span className="text-[10px] text-slate-400 block uppercase">TECHNIQUE OBSERVATIONS</span>
                    <span className="text-base font-bold text-cyan-300 block mt-0.5">
                      {selectedTechnique.count} Observations
                    </span>
                    <span className="text-[9px] text-slate-500">Command-Derived Ingest</span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#0b1019] border border-cyan-500/15">
                    <span className="text-[10px] text-slate-400 block uppercase">TACTIC CLASSIFICATION</span>
                    <span className="text-base font-bold text-cyan-400 block mt-0.5">
                      {selectedTechnique.tactic}
                    </span>
                    <span className="text-[9px] text-slate-500">MITRE Enterprise Matrix</span>
                  </div>
                </div>
              </div>

              {/* Observed Triggers & Commands */}
              <div className="p-4 rounded-xl bg-[#0e1422] border border-cyan-500/20 space-y-3">
                <h3 className="text-xs font-bold text-white uppercase flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  <span>COMMON TRIGGER COMMANDS FOR {selectedTechnique.id}</span>
                </h3>
                <div className="flex flex-wrap gap-2">
                  {selectedTechnique.commonCommands && selectedTechnique.commonCommands.length > 0 ? (
                    selectedTechnique.commonCommands.map((cmd) => (
                      <div
                        key={cmd}
                        className="px-3 py-1.5 rounded-lg bg-[#0b1019] border border-cyan-500/25 text-xs text-cyan-300 font-mono flex items-center gap-1.5"
                      >
                        <span className="text-slate-600">$</span>
                        <span>{cmd}</span>
                      </div>
                    ))
                  ) : (
                    <div className="text-xs text-slate-500">Heuristic signature mapping (network protocol probing).</div>
                  )}
                </div>
              </div>

              {/* Live Session Buffer Status (Explicitly Separated) */}
              <div className="p-3.5 rounded-xl bg-[#0e1422] border border-cyan-500/15 flex items-center justify-between text-xs">
                <div className="flex items-center gap-2">
                  <Radio className="w-4 h-4 text-slate-500" />
                  <span className="text-slate-300 font-bold uppercase">LIVE ACTIVE SESSIONS:</span>
                  <span className="text-slate-400">0 currently active in memory buffer</span>
                </div>
                <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-400 border border-slate-700">
                  REAL-TIME STREAM IDLE
                </span>
              </div>

              {/* Historical Recorded Sessions */}
              <div className="rounded-xl border border-cyan-500/20 bg-[#0e1422] overflow-hidden">
                <div className="p-3.5 bg-[#0b1019] border-b border-cyan-500/15 flex items-center justify-between">
                  <h3 className="text-xs font-bold text-white uppercase flex items-center gap-2">
                    <Activity className="w-4 h-4 text-cyan-400" />
                    <span>Sessions mapped to {selectedTechnique.id} (up to 15, not ranked)</span>
                  </h3>
                  <Link
                    href={`/sessions`}
                    className="text-[10px] text-cyan-400 hover:underline flex items-center gap-1"
                  >
                    <span>View All Sessions</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </Link>
                </div>

                <div className="divide-y divide-cyan-500/10">
                  {loadingTechniqueSessions ? (
                    <div className="p-6 text-center text-xs text-slate-400 flex items-center justify-center gap-2">
                      <RefreshCw className="w-4 h-4 text-cyan-400 animate-spin" />
                      <span>Loading historical session evidence for {selectedTechnique.id}...</span>
                    </div>
                  ) : techniqueSessionsError ? (
                    <div className="p-6 text-center text-xs text-amber-300">
                      Could not load sessions for {selectedTechnique.id}: {techniqueSessionsError}
                    </div>
                  ) : displayHistoricalSessions.length === 0 ? (
                    <div className="p-6 text-center text-xs text-slate-500 space-y-1">
                      <div>No historical interactive shell sessions recorded commands matching {selectedTechnique.id}.</div>
                      {selectedTechnique.id === 'T1110' && (
                        <div className="text-[11px] text-cyan-400">
                          Authentication-layer credential activity is recorded in{' '}
                          <Link href="/auth" className="underline font-bold hover:text-cyan-300">
                            Authentication & Credential Forensics
                          </Link>.
                        </div>
                      )}
                    </div>
                  ) : (
                    displayHistoricalSessions.map((s) => (
                      <div
                        key={s.session_id}
                        className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-cyan-950/20 transition-all text-xs"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="font-bold text-cyan-300">{s.session_id.slice(0, 12)}</span>
                            <span className="text-slate-600">•</span>
                            <span className="text-slate-300">{s.src_ip || s.attacker_ip}</span>
                            {s.country && (
                              <>
                                <span className="text-slate-600">•</span>
                                <span className="text-slate-400">{s.country}</span>
                              </>
                            )}
                          </div>
                          <div className="text-[10px] text-slate-400">
                            Intent: {s.intent || 'Observed Activity'} • Skill: {s.skill_level ?? 0}/10
                          </div>
                        </div>

                        <Link
                          href={`/sessions/${s.session_id}`}
                          className="px-2.5 py-1 rounded bg-cyan-500/15 border border-cyan-500/30 text-[10px] font-bold text-cyan-300 hover:bg-cyan-500/25 transition-all flex items-center gap-1 w-fit"
                        >
                          <span>INVESTIGATE CASE</span>
                          <ExternalLink className="w-2.5 h-2.5" />
                        </Link>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

export default function MitreInvestigationPage() {
  return (
    <Suspense fallback={<div className="p-12 text-center font-mono text-xs text-slate-400">Loading telemetry interface...</div>}>
      <MitreInvestigationPageContent />
    </Suspense>
  );
}
