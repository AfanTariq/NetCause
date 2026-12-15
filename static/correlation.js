(() => {
  const panel = document.getElementById('correlation-job');
  const cancel = document.getElementById('cancel-job');
  const connection = document.getElementById('connection');
  const stage = document.getElementById('stage');
  const bar = document.getElementById('bar');
  const details = document.getElementById('details');

  async function poll() {
    try {
      const response = await fetch(panel.dataset.status, {cache: 'no-store'});
      if (response.status === 404) {
        cancel.hidden = true;
        stage.textContent = 'Progress expired. Check the run history on the overview.';
        return;
      }
      if (!response.ok) throw new Error();
      const job = await response.json();
      connection.textContent = '';
      if (job.target) {
        window.location.replace(job.target);
        return;
      }
      const running = job.state === 'running';
      stage.textContent = running && job.cancel ? 'Cancelling…' : job.stage;
      bar.value = job.percent;
      const events = job.total == null ? '' : ' · ' + job.total.toLocaleString() + ' events in scope';
      details.textContent = job.percent + '% · ' + job.elapsed.toFixed(1) + 's elapsed' + events;
      cancel.hidden = !running || job.cancel || job.percent >= 99;
      if (!running) return;
    } catch {
      connection.textContent = 'Unable to fetch progress. Retrying…';
    }
    setTimeout(poll, 500);
  }
  poll();
})();
