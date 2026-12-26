(() => {
  'use strict';
  const page = document.documentElement;
  const os = window.matchMedia('(prefers-color-scheme: dark)');
  const key = 'theme';
  const preferred = () => {
    let choice;
    try { choice=localStorage.getItem(key); } catch {}
    if (choice === 'auto') return os.matches ? 'dark' : 'light';
    return choice === 'light' ? 'light' : 'dark';
  };
  const sourceColors = new WeakMap();
  function chartColors(chart, dark) {
    const palette = new Map([
      ['#382ca3','#92e7c4'],['#090031','#55b8ac'],
      ['rgb(56, 117, 203)','#92e7c4'],['rgb(50, 39, 151)','#a998ff'],
      ['rgb(5, 3, 45)','#ed9cdd'],['rgba(16, 202, 249, 0.5)','#4dd2d3'],
      ['rgba(56, 117, 203, 0.8)','#92e7c4'],['rgba(50, 39, 151, 0.7)','#a998ff'],
      ['rgba(5, 3, 45, 0.8)','#ed9cdd']
    ]);
    const tint = value=>Array.isArray(value)?value.map(tint):palette.get(value)||value;
    for(const dataset of chart.data.datasets) {
      if(!sourceColors.has(dataset))sourceColors.set(dataset,Object.fromEntries(
        ['backgroundColor','borderColor','pointBackgroundColor'].filter(k=>dataset[k]!==undefined).map(k=>[k,dataset[k]])
      ));
      for(const [k,value] of Object.entries(sourceColors.get(dataset))) {
        dataset[k]=dark?tint(value):value;
        if(dark && k==='backgroundColor' && chart.config.type==='line' && value instanceof CanvasGradient) {
          dataset[k]='rgba(119, 229, 194, .26)';
          dataset.borderColor='#92e7c4';
        } else if(!dark && value instanceof CanvasGradient && !('borderColor' in sourceColors.get(dataset))) {
          delete dataset.borderColor;
        }
      }
    }
  }
  // Statistics canvases are populated in a jQuery ready handler, sometimes
  // after pageshow. Wait for those datasets before applying the palette.
  function setupStatistics() {
    render(preferred());
    if (!window.Chart?.instances || !window.ResizeObserver) return;
    const parents = new Map();
    const observer = new ResizeObserver(entries => {
      for (const {target, contentRect} of entries) {
        const chart = parents.get(target);
        const width = Math.floor(contentRect.width);
        if (!width || !chart?.canvas?.isConnected) continue;
        // The parent has automatic height. Deriving both dimensions from
        // width lets charts expand as well as shrink when columns reflow.
        const height = chart.config.type === 'doughnut' ? width : Math.floor(width / 2);
        if (width !== chart.width || height !== chart.height) chart.resize(width, height);
      }
    });
    for (const chart of Object.values(window.Chart.instances)) {
      if (!chart.canvas?.closest('.nw-statistics .nw-main')) continue;
      // A single observer owns resizing. Competing automatic resizes can
      // constrain a growing chart to the last rendered canvas height.
      chart.options.responsive = false;
      chart.update('none');
      const parent = chart.canvas.parentElement;
      parents.set(parent, chart);
      observer.observe(parent);
    }
  }
  function render(theme) {
    const dark = theme === 'dark';
    page.dataset.theme = theme;
    const toolbar = document.querySelector('meta[name="theme-color"]');
    if (toolbar) toolbar.content = dark ? '#131619' : '#f5f7f6';
    for (const button of document.querySelectorAll('.ts-theme')) {
      button.setAttribute('aria-pressed',String(dark));
      button.title = dark ? 'Use light mode' : 'Use dark mode';
    }
    const charts = window.Chart;
    if (charts?.defaults && charts.instances) {
      charts.defaults.color=dark?'#b8c2c7':'#50617b';
      charts.defaults.borderColor=dark?'#33383c':'#dce4ef';
      for (const chart of Object.values(charts.instances)) {
        if (!chart?.canvas?.isConnected) continue;
        chart.stop();
        chartColors(chart,dark);
        for (const scale of Object.values(chart.scales || {})) {
          if (scale.options.ticks) scale.options.ticks.color=charts.defaults.color;
          if (scale.options.grid) scale.options.grid.color=charts.defaults.borderColor;
          if (scale.options.pointLabels) scale.options.pointLabels.color=charts.defaults.color;
        }
        if(chart.options.plugins?.legend?.labels) chart.options.plugins.legend.labels.color=charts.defaults.color;
        chart.update('none');
      }
    }
  }
  render(preferred());
  window.addEventListener('storage',e=>{ if(e.key===key || !e.key)render(preferred()); });
  os.addEventListener('change',()=>render(preferred()));
  window.addEventListener('pageshow',()=>render(preferred()));
  document.addEventListener('DOMContentLoaded',()=>{
    if (document.body.classList.contains('nw-statistics') && window.jQuery) {
      window.jQuery(setupStatistics);
    }
    for (const button of document.querySelectorAll('.ts-theme')) {
      button.addEventListener('click',()=>{
        const value = page.dataset.theme==='dark'?'light':'dark';
        try { localStorage.setItem(key,value); } catch {}
        render(value);
      });
    }
    render(preferred());
  });
})();
