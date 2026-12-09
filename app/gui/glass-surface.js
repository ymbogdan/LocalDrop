(function () {
  const probe = document.createElement("div");
  probe.style.backdropFilter = "url(#glass)";
  const canBend = probe.style.backdropFilter !== "";

  function mapFor(width, height, radius, borderWidth, blur, brightness, opacity, mix) {
    const edge = Math.min(width, height) * (borderWidth * 0.5);
    const id = "g" + Math.random().toString(36).slice(2);
    const svg = `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id="${id}-x" x1="100%" y1="0%" x2="0%" y2="0%">
          <stop offset="0%" stop-color="#0000"/>
          <stop offset="100%" stop-color="red"/>
        </linearGradient>
        <linearGradient id="${id}-y" x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stop-color="#0000"/>
          <stop offset="100%" stop-color="blue"/>
        </linearGradient>
        <filter id="${id}-soft" filterUnits="userSpaceOnUse" x="0" y="0" width="${width}" height="${height}" color-interpolation-filters="sRGB">
          <feGaussianBlur stdDeviation="${blur}"/>
        </filter>
      </defs>
      <rect width="${width}" height="${height}" fill="black"/>
      <rect width="${width}" height="${height}" rx="${radius}" fill="url(#${id}-x)"/>
      <rect width="${width}" height="${height}" rx="${radius}" fill="url(#${id}-y)" style="mix-blend-mode:${mix}"/>
      <rect x="${edge}" y="${edge}" width="${Math.max(0, width - edge * 2)}" height="${Math.max(0, height - edge * 2)}" rx="${radius}" fill="hsl(0 0% ${brightness}% / ${opacity})" filter="url(#${id}-soft)"/>
    </svg>`;
    return "data:image/svg+xml," + encodeURIComponent(svg);
  }

  function mount(element) {
    if (!canBend || element.dataset.glassReady) return;
    element.dataset.glassReady = "1";
    const filterId = "glass-filter-" + Math.random().toString(36).slice(2);
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "glass-surface__filter");
    svg.setAttribute("aria-hidden", "true");
    const filter = document.createElementNS("http://www.w3.org/2000/svg", "filter");
    filter.setAttribute("id", filterId);
    filter.setAttribute("color-interpolation-filters", "sRGB");
    filter.setAttribute("x", "0%");
    filter.setAttribute("y", "0%");
    filter.setAttribute("width", "100%");
    filter.setAttribute("height", "100%");
    const image = document.createElementNS("http://www.w3.org/2000/svg", "feImage");
    image.setAttribute("x", "0");
    image.setAttribute("y", "0");
    image.setAttribute("width", "100%");
    image.setAttribute("height", "100%");
    image.setAttribute("preserveAspectRatio", "none");
    image.setAttribute("result", "map");
    function channel(scale, matrix, result) {
      const displace = document.createElementNS("http://www.w3.org/2000/svg", "feDisplacementMap");
      displace.setAttribute("in", "SourceGraphic");
      displace.setAttribute("in2", "map");
      displace.setAttribute("scale", String(scale));
      displace.setAttribute("xChannelSelector", "R");
      displace.setAttribute("yChannelSelector", "G");
      displace.setAttribute("result", "disp" + result);
      const color = document.createElementNS("http://www.w3.org/2000/svg", "feColorMatrix");
      color.setAttribute("in", "disp" + result);
      color.setAttribute("type", "matrix");
      color.setAttribute("values", matrix);
      color.setAttribute("result", result);
      filter.append(displace, color);
    }
    filter.appendChild(image);
    channel(-70, "1 0 0 0 0  0 0 0 0 0  0 0 0 0 0  0 0 0 1 0", "red");
    channel(-60, "0 0 0 0 0  0 1 0 0 0  0 0 0 0 0  0 0 0 1 0", "green");
    channel(-50, "0 0 0 0 0  0 0 0 0 0  0 0 1 0 0  0 0 0 1 0", "blue");
    const blend = document.createElementNS("http://www.w3.org/2000/svg", "feBlend");
    blend.setAttribute("in", "red");
    blend.setAttribute("in2", "green");
    blend.setAttribute("mode", "screen");
    blend.setAttribute("result", "rg");
    const blend2 = document.createElementNS("http://www.w3.org/2000/svg", "feBlend");
    blend2.setAttribute("in", "rg");
    blend2.setAttribute("in2", "blue");
    blend2.setAttribute("mode", "screen");
    blend2.setAttribute("result", "output");
    const blur = document.createElementNS("http://www.w3.org/2000/svg", "feGaussianBlur");
    blur.setAttribute("in", "output");
    blur.setAttribute("stdDeviation", "0.5");
    filter.append(blend, blend2, blur);
    const defs = document.createElementNS("http://www.w3.org/2000/svg", "defs");
    defs.appendChild(filter);
    svg.appendChild(defs);
    element.prepend(svg);
    element.classList.add("glass-surface", "glass-surface--svg");
    element.style.setProperty("--glass-frost", "0.1");
    element.style.setProperty("--glass-saturation", "1.35");
    element.style.setProperty("--filter-id", "url(#" + filterId + ")");
    let last = "";
    const paint = () => {
      const width = Math.max(2, Math.round(element.offsetWidth));
      const height = Math.max(2, Math.round(element.offsetHeight));
      const key = width + "x" + height;
      if (key === last) return;
      last = key;
      const radius = parseFloat(getComputedStyle(element).borderTopLeftRadius) || 20;
      const href = mapFor(width, height, Math.min(radius, width / 2, height / 2), 0.07, 11, 50, 0.93, "difference");
      image.setAttribute("href", href);
      image.setAttributeNS("http://www.w3.org/1999/xlink", "href", href);
    };
    paint();
    if (typeof ResizeObserver === "function") new ResizeObserver(paint).observe(element);
  }

  function mountAll() {}

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mountAll);
  else mountAll();
  window.mountGlassSurfaces = mountAll;
})();
