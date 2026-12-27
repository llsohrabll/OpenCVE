(() => {
  const banner = document.querySelector(".aim [data-active]");
  if (!banner) return;
  const labels = document.querySelectorAll(".aim [data-step]");
  const url = new URL(location.href);
  url.searchParams.set("poll", "1");
  let rounds = 0;
  async function poll() {
    try {
      const response = await fetch(url, {cache: "no-store", credentials: "same-origin"});
      if (!response.ok) throw Error();
      const status = await response.json();
      if (!status.active) {
        location.replace(location.href.split("#")[0]);
        return;
      }
      labels.forEach((node, i) => { node.textContent = status.steps[i] || "Waiting"; });
      if (++rounds > 150) throw Error();
      setTimeout(poll, 2000);
    } catch {
      banner.textContent = "Status unavailable. Refresh Activity to see the latest result.";
    }
  }
  setTimeout(poll, 1500);
})();
