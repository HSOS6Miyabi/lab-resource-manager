// Opening a new dialog (including a confirmation) replaces the previous intent.
// The route check also covers the period before a queued hashchange is dispatched.
export function createDialogIntent(route) {
  let generation = 0;
  const invalidate = () => { generation++; };
  return {
    invalidate,
    begin() {
      invalidate();
      const stamp = generation;
      const path = route();
      return () => generation === stamp && route() === path;
    },
  };
}
