"""
Web Dashboard - Single-file HTML dashboard for aggregated bug hunt view.
"""
import json
import logging
from pathlib import Path
from typing import Optional
from bug_hunter.models import BugHuntState, GitHubIssue, IssueStatus, Severity

logger = logging.getLogger(__name__)

# Single-file HTML dashboard - dark theme, no build step, shareable
DASHBOARD_HTML = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Bug Hunt Dashboard</title>
<style>
:root {
    --bg: #0d1117;
    --bg-secondary: #161b22;
    --bg-tertiary: #21262d;
    --border: #30363d;
    --text: #e6edf3;
    --text-muted: #8b949e;
    --accent: #58a6ff;
    --accent-hover: #79b8ff;
    --success: #3fb950;
    --warning: #d29922;
    --danger: #f85149;
    --purple: #a371f7;
    --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
    --radius: 6px;
    --transition: 150ms ease;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: var(--font); background: var(--bg); color: var(--text); line-height: 1.5; min-height: 100vh; }
a { color: var(--accent); text-decoration: none; }
a:hover { color: var(--accent-hover); text-decoration: underline; }
.container { max-width: 1400px; margin: 0 auto; padding: 24px; }
header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; padding-bottom: 16px; border-bottom: 1px solid var(--border); }
h1 { font-size: 1.5rem; font-weight: 600; }
.controls { display: flex; gap: 12px; flex-wrap: wrap; }
select, input { background: var(--bg-tertiary); border: 1px solid var(--border); color: var(--text); padding: 8px 12px; border-radius: var(--radius); font-size: 0.875rem; }
select:focus, input:focus { outline: none; border-color: var(--accent); }
.stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }
.stat-card { background: var(--bg-secondary); border: 1px solid var(--border); border-radius: var(--radius); padding: 20px; }
.stat-card h3 { font-size: 0.75rem; text-transform: uppercase; color: var(--text-muted); margin-bottom: 8px; letter-spacing: 0.5px; }
.stat-card .value { font-size: 2rem; font-weight: 600; }
.stat-card.warning .value { color: var(--warning); }
.stat-card.danger .value { color: var(--danger); }
.stat-card.success .value { color: var(--success); }
.stat-card.info .value { color: var(--accent); }
.tabs { display: flex; gap: 4px; margin-bottom: 16px; border-bottom: 1px solid var(--border); }
.tab { padding: 12px 20px; background: none; border: none; color: var(--text-muted); font-size: 0.875rem; cursor: pointer; border-bottom: 2px solid transparent; margin-bottom: -1px; transition: var(--transition); }
.tab:hover { color: var(--text); background: var(--bg-secondary); }
.tab.active { color: var(--accent); border-bottom-color: var(--accent); }
.tab-panel { display: none; }
.tab-panel.active { display: block; animation: fadeIn 150ms ease; }
@keyframes fadeIn { from { opacity: 0; transform: translateY(4px); } to { opacity: 1; transform: translateY(0); } }
table { width: 100%; border-collapse: collapse; font-size: 0.875rem; }
th, td { padding: 12px; text-align: left; border-bottom: 1px solid var(--border); }
th { font-weight: 600; color: var(--text-muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.5px; background: var(--bg-secondary); position: sticky; top: 0; z-index: 1; }
tr:hover { background: var(--bg-secondary); }
td { vertical-align: middle; }
.repo-name { font-weight: 500; }
.severity { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.7rem; font-weight: 600; text-transform: uppercase; }
.severity.critical { background: #f8514922; color: var(--danger); }
.severity.high { background: #f8514922; color: var(--danger); }
.severity.medium { background: #d2992222; color: var(--warning); }
.severity.low { background: #3fb95022; color: var(--success); }
.severity.fixed { background: #3fb95022; color: var(--success); }
.tool-badge { background: var(--bg-tertiary); padding: 2px 8px; border-radius: 4px; font-size: 0.7rem; font-weight: 500; color: var(--text-muted); }
.status-badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.7rem; font-weight: 600; }
.status-badge.open { background: #58a6ff22; color: var(--accent); }
.status-badge.closed { background: #8b949e22; color: var(--text-muted); }
.status-badge.fixed { background: #3fb95022; color: var(--success); }
.file-path { font-family: monospace; font-size: 0.8rem; color: var(--text-muted); }
.issue-link { font-weight: 500; }
.empty-state { text-align: center; padding: 48px; color: var(--text-muted); }
.empty-state svg { width: 64px; height: 64px; margin-bottom: 16px; opacity: 0.5; }
.toolbar { display: flex; gap: 12px; margin-bottom: 16px; flex-wrap: wrap; align-items: center; }
.search-box { flex: 1; min-width: 200px; }
.search-box input { width: 100%; }
.pagination { display: flex; justify-content: center; gap: 8px; margin-top: 16px; }
.page-btn { padding: 8px 16px; background: var(--bg-tertiary); border: 1px solid var(--border); color: var(--text); border-radius: var(--radius); cursor: pointer; }
.page-btn:hover { background: var(--accent); border-color: var(--accent); }
.page-btn.active { background: var(--accent); border-color: var(--accent); color: var(--bg); }
.page-btn:disabled { opacity: 0.5; cursor: not-allowed; }
.loading { text-align: center; padding: 32px; color: var(--text-muted); }
.spinner { display: inline-block; width: 24px; height: 24px; border: 2px solid var(--border); border-top-color: var(--accent); border-radius: 50%; animation: spin 1s linear infinite; margin-right: 12px; vertical-align: middle; }
@keyframes spin { to { transform: rotate(360deg); } }
.repo-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 16px; padding: 16px; background: var(--bg-secondary); border: 1px solid var(--border); border-radius: var(--radius); }
.repo-meta { display: flex; gap: 16px; font-size: 0.875rem; color: var(--text-muted); }
@media (max-width: 768px) {
    .container { padding: 16px; }
    .stats-grid { grid-template-columns: repeat(2, 1fr); }
    th, td { padding: 8px; }
    .file-path { display: none; }
}
</style>
</head>
<body>
<div class="container">
    <header>
        <h1>🐛 Bug Hunt Dashboard</h1>
        <div class="controls">
            <select id="repoFilter"><option value="">All Repositories</option></select>
            <select id="statusFilter"><option value="">All Statuses</option><option value="open">Open</option><option value="closed">Closed</option><option value="fixed">Fixed</option></select>
            <select id="severityFilter"><option value="">All Severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
            <select id="toolFilter"><option value="">All Tools</option></select>
            <button id="refreshBtn">🔄 Refresh</button>
        </div>
    </header>

    <div class="stats-grid" id="statsGrid">
        <div class="stat-card"><h3>Total Issues</h3><div class="value" id="statTotal">0</div></div>
        <div class="stat-card danger"><h3>Critical</h3><div class="value" id="statCritical">0</div></div>
        <div class="stat-card warning"><h3>High</h3><div class="value" id="statHigh">0</div></div>
        <div class="stat-card"><h3>Medium</h3><div class="value" id="statMedium">0</div></div>
        <div class="stat-card success"><h3>Low</h3><div class="value" id="statLow">0</div></div>
        <div class="stat-card info"><h3>Fixed</h3><div class="value" id="statFixed">0</div></div>
        <div class="stat-card"><h3>Repos</h3><div class="value" id="statRepos">0</div></div>
        <div class="stat-card"><h3>Tools</h3><div class="value" id="statTools">0</div></div>
    </div>

    <div class="tabs" id="tabs">
        <button class="tab active" data-tab="issues">Issues</button>
        <button class="tab" data-tab="repos">Repositories</button>
        <button class="tab" data-tab="prs">Pull Requests</button>
        <button class="tab" data-tab="trends">Trends</button>
    </div>

    <div class="tab-panel active" id="panel-issues">
        <div class="toolbar">
            <div class="search-box"><input type="text" id="searchInput" placeholder="Search issues... (file, rule, message)"></div>
            <span id="issueCount" style="color: var(--text-muted); font-size: 0.875rem;"></span>
        </div>
        <div class="loading" id="issuesLoading"><div class="spinner"></div>Loading issues...</div>
        <table id="issuesTable" style="display:none;">
            <thead>
                <tr>
                    <th>Repository</th>
                    <th>Issue</th>
                    <th>Tool</th>
                    <th>Severity</th>
                    <th>File</th>
                    <th>Status</th>
                    <th>Created</th>
                </tr>
            </thead>
            <tbody id="issuesBody"></tbody>
        </table>
        <div class="empty-state" id="issuesEmpty" style="display:none;">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M9 12h6M9 12a9 9 0 110-18 9 9 0 010 18z"/></svg>
            <p>No issues found matching filters</p>
        </div>
        <div class="pagination" id="issuesPagination"></div>
    </div>

    <div class="tab-panel" id="panel-repos">
        <div class="loading" id="reposLoading"><div class="spinner"></div>Loading repositories...</div>
        <table id="reposTable" style="display:none;">
            <thead>
                <tr>
                    <th>Repository</th>
                    <th>Total Issues</th>
                    <th>Critical</th>
                    <th>High</th>
                    <th>Medium</th>
                    <th>Low</th>
                    <th>Fixed</th>
                    <th>Last Scan</th>
                </tr>
            </thead>
            <tbody id="reposBody"></tbody>
        </table>
    </div>

    <div class="tab-panel" id="panel-prs">
        <div class="loading" id="prsLoading"><div class="spinner"></div>Loading pull requests...</div>
        <table id="prsTable" style="display:none;">
            <thead>
                <tr>
                    <th>Repository</th>
                    <th>PR</th>
                    <th>Title</th>
                    <th>Status</th>
                    <th>Files Changed</th>
                    <th>Created</th>
                </tr>
            </thead>
            <tbody id="prsBody"></tbody>
        </table>
        <div class="empty-state" id="prsEmpty" style="display:none;">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M9 12h6M9 12a9 9 0 110-18 9 9 0 010 18z"/></svg>
            <p>No pull requests found</p>
        </div>
    </div>

    <div class="tab-panel" id="panel-trends">
        <div class="empty-state">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 3v18h18M7 16l4-4 4 4 6-6"/></svg>
            <p>Trend analysis coming soon - shows issue velocity over time</p>
        </div>
    </div>
</div>

<script>
// State
let allIssues = [];
let allRepos = [];
let allPRs = [];
let currentPage = 1;
const PAGE_SIZE = 50;

// DOM elements
const reposFilter = document.getElementById('repoFilter');
const statusFilter = document.getElementById('statusFilter');
const severityFilter = document.getElementById('severityFilter');
const toolFilter = document.getElementById('toolFilter');
const searchInput = document.getElementById('searchInput');
const refreshBtn = document.getElementById('refreshBtn');
const issuesTable = document.getElementById('issuesTable');
const issuesBody = document.getElementById('issuesBody');
const issuesEmpty = document.getElementById('issuesEmpty');
const issuesLoading = document.getElementById('issuesLoading');
const issuesPagination = document.getElementById('issuesPagination');
const issueCount = document.getElementById('issueCount');
const reposTable = document.getElementById('reposTable');
const reposBody = document.getElementById('reposBody');
const reposLoading = document.getElementById('reposLoading');
const prsTable = document.getElementById('prsTable');
const prsBody = document.getElementById('prsBody');
const prsLoading = document.getElementById('prsLoading');
const prsEmpty = document.getElementById('prsEmpty');

// Load data
async function loadData() {
    issuesLoading.style.display = 'block';
    issuesTable.style.display = 'none';
    issuesEmpty.style.display = 'none';
    reposLoading.style.display = 'block';
    reposTable.style.display = 'none';
    prsLoading.style.display = 'block';
    prsTable.style.display = 'none';
    prsEmpty.style.display = 'none';

    try {
        // Try multiple fetch paths for GitHub Pages deployment
        let state = null;

        // 1. First try bug_hunt_state.json (GitHub Pages - no leading dot)
        try {
            const resp = await fetch('bug_hunt_state.json');
            if (resp.ok) state = await resp.json();
        } catch {}

        // 2. Then try .bug_hunt_state.json (local development)
        if (!state) {
            try {
                const resp = await fetch('.bug_hunt_state.json');
                if (resp.ok) state = await resp.json();
            } catch {}
        }

        // 3. Then try latest_report.json (new file deployed to gh-pages)
        if (!state) {
            try {
                const resp = await fetch('latest_report.json');
                if (resp.ok) state = await resp.json();
            } catch {}
        }

        // 4. Fallback to reports/ directory (for local development)
        if (!state) {
            try {
                const resp = await fetch('reports/');
                if (resp.ok) {
                    const text = await resp.text();
                    const match = text.match(/hunt_report_[\d_]+\.json/);
                    if (match) {
                        const reportResp = await fetch('reports/' + match[0]);
                        if (reportResp.ok) {
                            const report = await reportResp.json();
                            state = { repos: report.repo_results || {} };
                        }
                    }
                }
            } catch {}
        }

        if (state) {
            processState(state);
        } else {
            showEmptyState();
        }
    } catch (e) {
        console.error('Failed to load data:', e);
        showEmptyState();
    }
}

function processState(state) {
    allIssues = [];
    allRepos = [];
    allPRs = [];

    // New format: repos is a list of RepoState objects
    for (const repoState of state.repos || []) {
        const repoName = repoState.path || repoState.repo_full_name || repoState.name;
        
        // Build repo summary
        const repoSummary = {
            name: repoName,
            issues: [],
            open_prs: repoState.open_prs || [],
            lastScan: repoState.last_scan,
        };
        
        // Add CodeIssues from repoState.issues
        for (const issue of repoState.issues || []) {
            const issueData = {
                ...issue,
                repository: repoName,
                url: issue.url || "",
                number: issue.number || 0,
                state: issue.state || "open",
                created_at: issue.created_at || new Date().toISOString(),
                labels: issue.labels || [],
                title: issue.title || issue.rule_id || "Unknown",
                body: issue.body || issue.message || "",
                rule_id: issue.rule_id,
                tool: issue.tool,
                severity: issue.severity,
                source_location_key: issue.file_path ? `${issue.file_path}:${issue.line_number}:${issue.rule_id}` : "",
            };
            allIssues.push(issueData);
            repoSummary.issues.push(issueData);
        }
        
        // Also add GitHubIssues from open_prs (these are the ones created on GitHub)
        for (const pr of repoState.open_prs || []) {
            const prData = {
                ...pr,
                repository: repoName,
            };
            allIssues.push(prData);
            repoSummary.issues.push(prData);
            
            // Also track as PR
            allPRs.push(prData);
        }
        
        allRepos.push(repoSummary);
    }

    // Populate filters
    populateFilters();
    renderStats();
    renderIssues();
    renderRepos();
    renderPRs();
    issuesLoading.style.display = 'none';
    reposLoading.style.display = 'none';
    prsLoading.style.display = 'none';
}

function populateFilters() {
    const repos = [...new Set(allIssues.map(i => i.repository))].sort();
    const tools = [...new Set(allIssues.map(i => {
        const labels = i.labels || [];
        return labels.find(l => !['bug','automated','critical','high','medium','low','fixed','security','performance','style','documentation','duplicate'].includes(l)) || labels[0] || 'unknown';
    }))].sort();

    reposFilter.innerHTML = '<option value="">All Repositories</option>' + repos.map(r => `<option value="${r}">${r}</option>`).join('');
    toolFilter.innerHTML = '<option value="">All Tools</option>' + tools.map(t => `<option value="${t}">${t}</option>`).join('');
}

function renderStats() {
    const total = allIssues.length;
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, fixed: 0 };
    
    for (const issue of allIssues) {
        const sev = (issue.severity || (issue.labels || []).find(l => ['critical','high','medium','low','fixed'].includes(l)) || 'medium');
        if (bySeverity.hasOwnProperty(sev)) bySeverity[sev]++;
    }

    document.getElementById('statTotal').textContent = total;
    document.getElementById('statCritical').textContent = bySeverity.critical;
    document.getElementById('statHigh').textContent = bySeverity.high;
    document.getElementById('statMedium').textContent = bySeverity.medium;
    document.getElementById('statLow').textContent = bySeverity.low;
    document.getElementById('statFixed').textContent = bySeverity.fixed;
    document.getElementById('statRepos').textContent = allRepos.length;
    document.getElementById('statTools').textContent = [...new Set(allIssues.map(i => i.tool || (i.labels || [])[0]))].length;
}

function getFilteredIssues() {
    let filtered = allIssues;
    
    const repo = reposFilter.value;
    const status = statusFilter.value;
    const severity = severityFilter.value;
    const tool = toolFilter.value;
    const search = searchInput.value.toLowerCase();

    if (repo) filtered = filtered.filter(i => i.repository === repo);
    if (status) filtered = filtered.filter(i => i.state === status);
    if (severity) filtered = filtered.filter(i => i.severity === severity || (i.labels || []).includes(severity));
    if (tool) filtered = filtered.filter(i => i.tool === tool || (i.labels || []).includes(tool));
    if (search) {
        filtered = filtered.filter(i => 
            (i.title || '').toLowerCase().includes(search) ||
            (i.rule_id || '').toLowerCase().includes(search) ||
            (i.message || '').toLowerCase().includes(search) ||
            (i.source_location_key || '').toLowerCase().includes(search)
        );
    }

    return filtered;
}

function renderIssues() {
    const filtered = getFilteredIssues();
    issueCount.textContent = `${filtered.length} issue${filtered.length !== 1 ? 's' : ''}`;

    const start = (currentPage - 1) * PAGE_SIZE;
    const pageIssues = filtered.slice(start, start + PAGE_SIZE);

    if (pageIssues.length === 0) {
        issuesTable.style.display = 'none';
        issuesEmpty.style.display = 'block';
        issuesPagination.innerHTML = '';
        return;
    }

    issuesTable.style.display = 'table';
    issuesEmpty.style.display = 'none';

    issuesBody.innerHTML = pageIssues.map(issue => {
        const labels = issue.labels || [];
        const severityLabel = issue.severity || labels.find(l => ['critical','high','medium','low'].includes(l)) || 'medium';
        const statusLabel = issue.state || 'open';
        const toolLabel = issue.tool || labels.find(l => !['bug','automated','critical','high','medium','low','fixed','security','performance','style','documentation','duplicate'].includes(l)) || 'unknown';
        
        // Parse file_path and line from source_location_key
        let filePath = '', lineNumber = 0;
        const sourceLoc = issue.source_location_key || '';
        if (sourceLoc) {
            const parts = sourceLoc.split(':');
            if (parts.length >= 2) {
                filePath = parts[0];
                lineNumber = parseInt(parts[1]) || 0;
            }
        }

        return `
            <tr>
                <td><span class="repo-name">${escapeHtml(issue.repository)}</span></td>
                <td>
                    ${issue.url ? `<a href="${escapeHtml(issue.url)}" target="_blank" class="issue-link">#${issue.number}</a>` : `#${issue.number}`}
                    <br><small>${escapeHtml(issue.rule_id || 'unknown')}</small>
                </td>
                <td><span class="tool-badge">${escapeHtml(toolLabel)}</span></td>
                <td><span class="severity ${severityLabel}">${severityLabel}</span></td>
                <td><span class="file-path">${escapeHtml(filePath)}:${lineNumber}</span></td>
                <td><span class="status-badge ${statusLabel}">${statusLabel}</span></td>
                <td>${formatDate(issue.created_at)}</td>
            </tr>
        `;
    }).join('');

    renderPagination(filtered.length);
}

function renderPagination(total) {
    const totalPages = Math.ceil(total / PAGE_SIZE);
    if (totalPages <= 1) {
        issuesPagination.innerHTML = '';
        return;
    }

    let html = '';
    if (currentPage > 1) {
        html += `<button class="page-btn" onclick="goPage(${currentPage - 1})">← Prev</button>`;
    }
    
    for (let i = 1; i <= totalPages; i++) {
        if (i === 1 || i === totalPages || (i >= currentPage - 2 && i <= currentPage + 2)) {
            html += `<button class="page-btn ${i === currentPage ? 'active' : ''}" onclick="goPage(${i})">${i}</button>`;
        } else if (i === currentPage - 3 || i === currentPage + 3) {
            html += `<span style="padding: 0 8px; color: var(--text-muted);">…</span>`;
        }
    }
    
    if (currentPage < totalPages) {
        html += `<button class="page-btn" onclick="goPage(${currentPage + 1})">Next →</button>`;
    }
    
    issuesPagination.innerHTML = html;
}

function goPage(page) {
    currentPage = page;
    renderIssues();
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

function renderRepos() {
    const repoList = [...allRepos].sort((a, b) => b.issues.length - a.issues.length);
    
    reposBody.innerHTML = repoList.map(repo => {
        const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, fixed: 0 };
        for (const issue of repo.issues) {
            const sev = issue.severity || (issue.labels || []).find(l => ['critical','high','medium','low','fixed'].includes(l)) || 'medium';
            if (bySeverity.hasOwnProperty(sev)) bySeverity[sev]++;
        }
        
        return `
            <tr>
                <td><strong>${escapeHtml(repo.name)}</strong></td>
                <td>${repo.issues.length}</td>
                <td><span class="severity critical">${bySeverity.critical}</span></td>
                <td><span class="severity high">${bySeverity.high}</span></td>
                <td><span class="severity medium">${bySeverity.medium}</span></td>
                <td><span class="severity low">${bySeverity.low}</span></td>
                <td><span class="severity fixed">${bySeverity.fixed}</span></td>
                <td>${repo.lastScan ? formatDate(repo.lastScan) : 'Never'}</td>
            </tr>
        `;
    }).join('');
    
    reposTable.style.display = 'table';
}

function renderPRs() {
    if (allPRs.length === 0) {
        prsTable.style.display = 'none';
        prsEmpty.style.display = 'block';
        return;
    }
    
    prsTable.style.display = 'table';
    prsEmpty.style.display = 'none';
    
    prsBody.innerHTML = allPRs.map(pr => {
        const statusLabel = pr.state || 'open';
        return `
            <tr>
                <td><span class="repo-name">${escapeHtml(pr.repository)}</span></td>
                <td><a href="${escapeHtml(pr.url)}" target="_blank" class="issue-link">#${pr.number}</a></td>
                <td>${escapeHtml(pr.title)}</td>
                <td><span class="status-badge ${statusLabel}">${statusLabel}</span></td>
                <td><span class="file-path">${(pr.files_changed || []).join(', ') || '-'}</span></td>
                <td>${formatDate(pr.created_at)}</td>
            </tr>
        `;
    }).join('');
}

function formatDate(dateStr) {
    if (!dateStr) return '-';
    try {
        return new Date(dateStr).toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch { return dateStr; }
}

function escapeHtml(text) {
    if (!text) return '';
    return String(text).replace(/[&<>"']/g, m => ({'&':'&','<':'<','>':'>','"':'"',"'":'''}[m]));
}

function showEmptyState() {
    issuesLoading.style.display = 'none';
    issuesEmpty.style.display = 'block';
    issuesEmpty.innerHTML = `
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M9 12h6M9 12a9 9 0 110-18 9 9 0 010 18z"/></svg>
        <p>No data found. Run the bug hunter to generate reports.</p>
        <p style="font-size: 0.875rem; margin-top: 8px;">Expected: <code>bug_hunt_state.json</code>, <code>.bug_hunt_state.json</code>, <code>latest_report.json</code>, or <code>reports/hunt_report_*.json</code></p>
    `;
    reposLoading.style.display = 'none';
    prsLoading.style.display = 'none';
    prsEmpty.style.display = 'block';
}

// Event listeners
[reposFilter, statusFilter, severityFilter, toolFilter].forEach(el => el.addEventListener('change', () => { currentPage = 1; renderIssues(); }));
searchInput.addEventListener('input', () => { currentPage = 1; renderIssues(); });
refreshBtn.addEventListener('click', loadData);

// Tabs
document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
        tab.classList.add('active');
        document.getElementById('panel-' + tab.dataset.tab).classList.add('active');
    });
});

// Initial load
loadData();

// Auto-refresh every 5 minutes
setInterval(loadData, 5 * 60 * 1000);
</script>
</body>
</html>
"""

class DashboardGenerator:
    """Generates the HTML dashboard from bug hunt state."""
    
    def __init__(self, output_path: Path = Path("dashboard.html")):
        self.output_path = output_path
    
    def generate(self, state: BugHuntState, reports_dir: Path = Path("reports")):
        """Generate dashboard HTML with embedded data."""
        # Convert state to JSON-serializable dict
        state_dict = state.to_dict()
        
        # Also try to load latest report for additional data
        latest_report = self._load_latest_report(reports_dir)
        if latest_report:
            # Merge report data
            if "repo_results" in latest_report:
                for repo_name, repo_data in latest_report["repo_results"].items():
                    # Find matching repo in state_dict
                    for repo in state_dict.get("repos", []):
                        if repo.get("path") == repo_name:
                            # Could merge additional stats here
                            pass
        
        # Create HTML with embedded data
        html = DASHBOARD_HTML.replace(
            "let allIssues = [];",
            f"let allIssues = {json.dumps(self._flatten_issues(state_dict))};"
        ).replace(
            "let allRepos = [];",
            f"let allRepos = {json.dumps(self._flatten_repos(state_dict))};"
        ).replace(
            "let allPRs = [];",
            f"let allPRs = {json.dumps(self._flatten_prs(state_dict))};"
        )
        
        self.output_path.write_text(html)
        logger.info(f"Dashboard generated at {self.output_path}")
    
    def _flatten_issues(self, state_dict: dict) -> list:
        issues = []
        for repo_state in state_dict.get("repos", []):
            repo_name = repo_state.get("path", repo_state.get("name", ""))
            
            # Add CodeIssues from repo_state.issues
            for issue in repo_state.get("issues", []):
                # CodeIssue has: file_path, line_number, rule_id, message, severity, tool, etc.
                issue_data = {
                    **issue,
                    "repository": repo_name,
                    "url": issue.get("url", ""),
                    "number": issue.get("number", 0),
                    "state": issue.get("state", "open"),
                    "created_at": issue.get("created_at", ""),
                    "labels": issue.get("labels", []),
                    "title": issue.get("title", issue.get("rule_id", "Unknown")),
                    "body": issue.get("body", issue.get("message", "")),
                    "rule_id": issue.get("rule_id"),
                    "tool": issue.get("tool"),
                    "severity": issue.get("severity"),
                    "source_location_key": f"{issue.get('file_path', '')}:{issue.get('line_number', 0)}:{issue.get('rule_id', '')}" if issue.get('file_path') else "",
                }
                issues.append(issue_data)
            
            # Also add GitHubIssues from open_prs
            for pr in repo_state.get("open_prs", []):
                pr_data = {
                    **pr,
                    "repository": repo_name,
                }
                issues.append(pr_data)
        
        return issues
    
    def _flatten_repos(self, state_dict: dict) -> dict:
        repos = {}
        for repo_state in state_dict.get("repos", []):
            repo_name = repo_state.get("path", repo_state.get("name", ""))
            issues = []
            
            # Add CodeIssues
            for issue in repo_state.get("issues", []):
                issue_data = {
                    **issue,
                    "repository": repo_name,
                    "file_path": issue.get("file_path", ""),
                    "line_number": issue.get("line_number", 0),
                    "rule_id": issue.get("rule_id", ""),
                    "tool": issue.get("tool", "unknown"),
                    "message": issue.get("message", ""),
                    "severity": issue.get("severity", "medium"),
                    "state": issue.get("state", "open"),
                    "created_at": issue.get("created_at", ""),
                    "labels": issue.get("labels", []),
                    "title": issue.get("title", issue.get("rule_id", "Unknown")),
                    "body": issue.get("body", issue.get("message", "")),
                    "url": issue.get("url", ""),
                    "number": issue.get("number", 0),
                }
                issues.append(issue_data)
            
            # Also add GitHubIssues from open_prs
            for pr in repo_state.get("open_prs", []):
                pr_data = {
                    **pr,
                    "repository": repo_name,
                }
                issues.append(pr_data)
            
            repos[repo_name] = {
                "name": repo_name,
                "issues": issues,
                "last_scan": repo_state.get("last_scan"),
            }
        return repos
    
    def _flatten_prs(self, state_dict: dict) -> list:
        prs = []
        for repo_state in state_dict.get("repos", []):
            repo_name = repo_state.get("path", repo_state.get("name", ""))
            for pr in repo_state.get("open_prs", []):
                pr_data = {
                    **pr,
                    "repository": repo_name,
                }
                prs.append(pr_data)
        return prs
    
    def _load_latest_report(self, reports_dir: Path) -> Optional[dict]:
        if not reports_dir.exists():
            return None
        reports = sorted(reports_dir.glob("hunt_report_*.json"), reverse=True)
        if not reports:
            return None
        try:
            with open(reports[0]) as f:
                return json.load(f)
        except Exception:
            return None


def generate_dashboard(state_file: Path = Path(".bug_hunt_state.json"), output: Path = Path("dashboard.html")):
    """Convenience function to generate dashboard from state file."""
    from bug_hunter.models import BugHuntState
    state = BugHuntState.load(state_file)
    generator = DashboardGenerator(output)
    generator.generate(state)
