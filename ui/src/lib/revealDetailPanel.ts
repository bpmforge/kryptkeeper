// Below xl a list page's detail panel stacks under its table, so selecting a
// row changes something far off-screen. Focus moves with the scroll so
// keyboard and screen-reader users land on the detail too.
export function revealDetailPanel(el: HTMLElement | null) {
  if (!el || window.matchMedia("(min-width: 80rem)").matches) return;
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  el.focus({ preventScroll: true });
  // Optional: jsdom, which every page test renders in, has no scrollIntoView.
  el.scrollIntoView?.({ block: "start", behavior: reduced ? "auto" : "smooth" });
}
