(() => {
  'use strict';
  const page = document.documentElement;
  const os = window.matchMedia('(prefers-color-scheme: dark)');
  const key = 'theme';
  const preferred = () => {
    let choice;
    try { choice=localStorage.getItem(key); } catch {}
    return ['dark','light'].includes(choice) ? choice : os.matches ? 'dark' : 'light';
  };
  const sourceColors = new WeakMap();
  function chartColors(chart, dark) {
    const palette = new Map([
      ['#382ca3','#8aa1ff'],['#090031','#9aafff'],
      ['rgb(56, 117, 203)','#71a4ff'],['rgb(50, 39, 151)','#a998ff'],
      ['rgb(5, 3, 45)','#ed9cdd'],['rgba(16, 202, 249, 0.5)','#4dd2d3'],
      ['rgba(56, 117, 203, 0.8)','#71a4ff'],['rgba(50, 39, 151, 0.7)','#a998ff'],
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
          dataset[k]='rgba(132, 160, 255, .26)';
          dataset.borderColor='#8aa1ff';
        } else if(!dark && value instanceof CanvasGradient && !('borderColor' in sourceColors.get(dataset))) {
          delete dataset.borderColor;
        }
      }
    }
  }
  function render(theme) {
    const dark = theme === 'dark';
    page.dataset.theme = theme;
    for (const button of document.querySelectorAll('.ts-theme')) {
      button.setAttribute('aria-pressed',String(dark));
      button.title = dark ? 'Use light mode' : 'Use dark mode';
    }
    const charts = window.Chart;
    if (charts?.defaults && charts.instances) {
      charts.defaults.color=dark?'#becce4':'#50617b';
      charts.defaults.borderColor=dark?'#3b4c66':'#dce4ef';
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
