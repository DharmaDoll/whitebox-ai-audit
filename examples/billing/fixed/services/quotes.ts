export function calculateQuote(formula: string): number {
  const rates: Record<string, number> = { basic: 100, premium: 250 };
  if (!Object.hasOwn(rates, formula)) throw new Error("unknown plan");
  return rates[formula];
}
