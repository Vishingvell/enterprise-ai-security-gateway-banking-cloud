(function () {
  const canvas = document.getElementById("trendChart");
  if (!canvas || !window.gatewayMetrics) return;

  const trend = window.gatewayMetrics.activity_trend || [];
  const ctx = canvas.getContext("2d");
  const width = canvas.width = canvas.offsetWidth;
  const height = canvas.height = 220;
  const padding = 28;
  const maxValue = Math.max(1, ...trend.map((item) => Math.max(item.requests, item.blocked)));
  const barWidth = trend.length ? (width - padding * 2) / trend.length : 24;

  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#f8fafc";
  ctx.fillRect(0, 0, width, height);
  ctx.strokeStyle = "#d9e2ec";
  ctx.beginPath();
  ctx.moveTo(padding, height - padding);
  ctx.lineTo(width - padding, height - padding);
  ctx.stroke();

  trend.forEach((item, index) => {
    const x = padding + index * barWidth + 8;
    const requestHeight = ((height - padding * 2) * item.requests) / maxValue;
    const blockedHeight = ((height - padding * 2) * item.blocked) / maxValue;

    ctx.fillStyle = "#2563eb";
    ctx.fillRect(x, height - padding - requestHeight, Math.max(8, barWidth * 0.34), requestHeight);
    ctx.fillStyle = "#dc2626";
    ctx.fillRect(x + Math.max(10, barWidth * 0.38), height - padding - blockedHeight, Math.max(8, barWidth * 0.34), blockedHeight);
  });

  ctx.fillStyle = "#475569";
  ctx.font = "12px Inter, system-ui, sans-serif";
  ctx.fillText("Requests", padding, 16);
  ctx.fillStyle = "#dc2626";
  ctx.fillText("Blocked", padding + 82, 16);
})();

