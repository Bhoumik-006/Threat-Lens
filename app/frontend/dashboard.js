let threatChart;
let sourceChart;

const $ = (id) => document.getElementById(id);
const labelize = (value) => value.replaceAll('_', ' ').replace(/\b\w/g, (character) => character.toUpperCase());

async function loadStats() {
  const response = await fetch('/stats');
  if (!response.ok) throw Error('Stats unavailable');
  const data = await response.json();
  $('total').textContent = data.total.toLocaleString();
  $('high').textContent = data.high_confidence.toLocaleString();
  $('sourcesCount').textContent = data.by_source.length;
  if (data.recent_logs[0]) {
    $('lastIngest').textContent = new Date(data.recent_logs[0].started_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    $('lastStatus').textContent = `${labelize(data.recent_logs[0].status)} · ${labelize(data.recent_logs[0].source)}`;
  }
  const common = { responsive: true, maintainAspectRatio: false, plugins: { legend: { labels: { font: { family: 'Space Grotesk' }, usePointStyle: true, boxWidth: 8 } } } };
  if (threatChart) threatChart.destroy();
  threatChart = new Chart($('threatChart'), { type: 'doughnut', data: { labels: data.by_threat_type.map((item) => labelize(item._id)), datasets: [{ data: data.by_threat_type.map((item) => item.count), backgroundColor: ['#17221e', '#d6f36b', '#e6a84d', '#bdc8c0'], borderWidth: 0 }] }, options: { ...common, cutout: '70%' } });
  if (sourceChart) sourceChart.destroy();
  sourceChart = new Chart($('sourceChart'), { type: 'bar', data: { labels: data.by_source.map((item) => labelize(item._id)), datasets: [{ data: data.by_source.map((item) => item.count), backgroundColor: '#5b8d46', borderRadius: 1, barThickness: 18 }] }, options: { ...common, indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { grid: { color: '#edf0ec' }, ticks: { font: { family: 'DM Mono' } } }, y: { grid: { display: false }, ticks: { font: { family: 'Space Grotesk' } } } } } });
  $('logs').innerHTML = data.recent_logs.map((log) => `<div class="log"><span>${labelize(log.source)}</span><span class="${log.status === 'success' ? 'ok' : 'error'}">${labelize(log.status)} · ${log.records_processed || 0} records</span><span>${new Date(log.started_at).toLocaleString()}</span></div>`).join('') || '<div class="empty">No ingestion activity yet.</div>';
}

async function loadIocs() {
  const params = new URLSearchParams({ page_size: 50 });
  if ($('search').value) params.set('q', $('search').value);
  if ($('type').value) params.set('type', $('type').value);
  if ($('threat').value) params.set('threat_type', $('threat').value);
  const data = await fetch(`/iocs?${params}`).then((response) => response.json());
  $('rows').innerHTML = data.items.map((item) => `<tr><td>${item.indicator}</td><td>${item.type.toUpperCase()}</td><td><span class="tag ${item.threat_type}">${labelize(item.threat_type)}</span></td><td>${(item.sources || []).map(labelize).join(', ')}</td><td class="confidence">${Math.round(item.confidence_score)}%</td><td>${new Date(item.last_seen).toLocaleDateString()}</td></tr>`).join('') || '<tr><td colspan="6" class="empty">No indicators match these filters.</td></tr>';
}

async function load() {
  try {
    await Promise.all([loadStats(), loadIocs()]);
  } catch (error) {
    $('rows').innerHTML = '<tr><td colspan="6" class="empty">API unavailable. Start FastAPI and connect MongoDB.</td></tr>';
  }
}

$('refresh').onclick = async () => {
  await fetch('/ingest', { method: 'POST' });
  await load();
};
['search', 'type', 'threat'].forEach((id) => $(id).addEventListener('input', loadIocs));
load();
