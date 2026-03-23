import type { Metric } from "web-vitals";

export type VitalsMetric = {
  metricName: string;
  value: number;
  rating: "good" | "needs_improvement" | "poor";
};

const thresholds: Record<string, [number, number]> = {
  LCP: [2500, 4000],
  TTFB: [800, 1800],
  FCP: [1800, 3000],
  INP: [200, 500],
  CLS: [0.1, 0.25]
};

function rateMetric(metric: Metric): VitalsMetric["rating"] {
  const [good, poor] = thresholds[metric.name] ?? [0, 0];
  if (metric.value <= good) return "good";
  if (metric.value <= poor) return "needs_improvement";
  return "poor";
}

export async function captureWebVitals(
  onMetric: (metric: VitalsMetric) => void
): Promise<void> {
  const { onLCP, onTTFB, onFCP, onINP, onCLS } = await import("web-vitals");
  const report = (metric: Metric) => {
    onMetric({
      metricName: metric.name,
      value: metric.value,
      rating: rateMetric(metric)
    });
  };

  onLCP(report);
  onTTFB(report);
  onFCP(report);
  onINP(report);
  onCLS(report);
}
