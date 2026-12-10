import React, { useState, useEffect } from 'react';
import { Activity, TrendingUp, TrendingDown, Minus } from 'lucide-react';
import { THEME_COLORS, VITAL_CHART_CONFIG } from '../config/theme';
import { EmptyState } from './ui';

function resolveLabelPositions(rawItems, minY, maxY, minGap = 15) {
  if (!rawItems || rawItems.length === 0) return [];
  const sorted = [...rawItems].sort((a, b) => a.targetY - b.targetY);
  const placed = [];
  for (let i = 0; i < sorted.length; i++) {
    let y = Math.max(minY, Math.min(maxY, sorted[i].targetY));
    if (i > 0 && y - placed[i - 1].y < minGap) {
      y = placed[i - 1].y + minGap;
    }
    placed.push({ ...sorted[i], y });
  }
  for (let i = placed.length - 1; i >= 0; i--) {
    if (i === placed.length - 1) {
      placed[i].y = Math.min(maxY, placed[i].y);
    } else if (placed[i + 1].y - placed[i].y < minGap) {
      placed[i].y = Math.max(minY, placed[i + 1].y - minGap);
    }
  }
  return placed;
}

function formatMetricFallbackLabel(metricKey) {
  return String(metricKey || '')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function isMetricOutOfClinicalRef(metricKey, value) {
  const cfg = VITAL_CHART_CONFIG[metricKey];
  if (!cfg || typeof cfg.normalMin !== 'number' || typeof cfg.normalMax !== 'number') {
    return false;
  }
  const num = Number(value);
  return Number.isFinite(num) && (num < cfg.normalMin || num > cfg.normalMax);
}

function pickPreferredMetricKey(metricsObj, availableKeys) {
  if (!availableKeys.length) return '';
  const flaggedKey = availableKeys.find((k) => metricsObj[k]?.is_anomaly);
  if (flaggedKey) return flaggedKey;
  const outOfRefKey = availableKeys.find((k) => isMetricOutOfClinicalRef(k, metricsObj[k]?.latest_value));
  if (outOfRefKey) return outOfRefKey;
  if (availableKeys.includes('heart_rate')) return 'heart_rate';
  return availableKeys[0];
}

export default function VitalsTrendChart({ analysisData }) {
  const metrics = analysisData?.metrics || {};
  const availableKeys = Object.keys(metrics).filter((k) => metrics[k]?.series?.length > 0);
  const availableSignature = `${analysisData?.record_id || ''}:${availableKeys.join(',')}`;
  const preferredKey = pickPreferredMetricKey(metrics, availableKeys);

  const [selectedMetric, setSelectedMetric] = useState(preferredKey);
  const [hoveredPoint, setHoveredPoint] = useState(null);

  useEffect(() => {
    if (availableKeys.length > 0) {
      setSelectedMetric((prev) => (availableKeys.includes(prev) ? prev : pickPreferredMetricKey(metrics, availableKeys)));
      setHoveredPoint(null);
    }
  }, [availableSignature]);

  if (availableKeys.length === 0) {
    return (
      <div
        className="card dashboard-stack"
        style={{ gap: '12px' }}
        role="region"
        aria-label="Longitudinal Vitals Trend Chart"
      >
        <div className="card-title">
          <Activity size={20} color="var(--primary)" aria-hidden="true" />
          <h3 style={{ margin: 0, fontSize: '1.125rem', fontWeight: 700, color: 'var(--text)' }}>
            Longitudinal Vitals Trend Analysis
          </h3>
        </div>
        <EmptyState
          icon={Activity}
          iconTone="neutral"
          title="No Longitudinal Vitals Detected in Record"
          description="No measurable vital signs or numeric laboratory biomarkers (HR, BP, SpO2, Temp, Glucose, HbA1c, Hemoglobin, Creatinine, Cholesterol) were detected in this document."
        />
      </div>
    );
  }

  const effectiveKey = availableKeys.includes(selectedMetric) ? selectedMetric : preferredKey;
  const activeMetricData = metrics[effectiveKey];
  const config = VITAL_CHART_CONFIG[effectiveKey] || {
    label: formatMetricFallbackLabel(effectiveKey),
    unit: '',
    color: THEME_COLORS.primary,
    normalMin: null,
    normalMax: null
  };

  const series = activeMetricData?.series || [];
  const mean = Number(activeMetricData?.mean ?? 0);
  const std = Number(activeMetricData?.std ?? 0);
  const zScore = Number(activeMetricData?.z_score ?? 0);
  const slope = Number(activeMetricData?.slope ?? 0);
  const confidence = activeMetricData?.confidence || 'low';
  const isAnomaly = Boolean(activeMetricData?.is_anomaly);
  const hasStdBand = series.length >= 2 && std > 0;

  const hasNormalRef =
    typeof config.normalMin === 'number' &&
    typeof config.normalMax === 'number' &&
    config.normalMax > config.normalMin;

  const upperTolerance = mean + 2 * std;
  const lowerTolerance = Math.max(0, mean - 2 * std);

  const width = 720;
  const height = 300;
  const padding = { top: 30, right: 128, bottom: 48, left: 58 };
  const chartW = width - padding.left - padding.right;
  const chartH = height - padding.top - padding.bottom;

  const seriesMean = series.length > 0
    ? series.reduce((sum, pt) => sum + Number(pt.value || 0), 0) / series.length
    : mean;

  const regStartVal = series.length >= 2 ? seriesMean + slope * (0 - (series.length - 1) / 2) : seriesMean;
  const regEndVal = series.length >= 2 ? seriesMean + slope * ((series.length - 1) - (series.length - 1) / 2) : seriesMean;

  const allYValues = [
    ...series.map((s) => Number(s.value)),
    mean
  ];
  if (hasStdBand) {
    allYValues.push(upperTolerance, lowerTolerance);
  }
  if (series.length >= 2) {
    allYValues.push(regStartVal, regEndVal);
  }
  if (hasNormalRef) {
    allYValues.push(config.normalMin, config.normalMax);
  }

  const validYValues = allYValues.filter((v) => typeof v === 'number' && !Number.isNaN(v) && Number.isFinite(v));
  const minY = validYValues.length ? Math.min(...validYValues) : 0;
  const maxY = validYValues.length ? Math.max(...validYValues) : 100;
  const rangeY = Math.max(maxY - minY, 10);
  const displayMinY = Math.max(0, Math.floor(minY - rangeY * 0.14));
  const displayMaxY = Math.ceil(maxY + rangeY * 0.16);
  const displayRangeY = Math.max(displayMaxY - displayMinY, 1);

  const scaleX = (index) => {
    if (series.length <= 1) return padding.left + chartW / 2;
    return padding.left + (index / (series.length - 1)) * chartW;
  };

  const scaleY = (val) => {
    return padding.top + chartH - ((val - displayMinY) / displayRangeY) * chartH;
  };

  const linePoints = series.map((pt, idx) => `${scaleX(idx)},${scaleY(pt.value)}`).join(' ');

  const upperBandY = scaleY(upperTolerance);
  const lowerBandY = scaleY(lowerTolerance);
  const meanY = scaleY(mean);

  const bandPolygon = `
    ${padding.left},${upperBandY}
    ${padding.left + chartW},${upperBandY}
    ${padding.left + chartW},${lowerBandY}
    ${padding.left},${lowerBandY}
  `;

  const normTopY = hasNormalRef ? scaleY(config.normalMax) : 0;
  const normBotY = hasNormalRef ? scaleY(config.normalMin) : 0;
  const normHeight = hasNormalRef ? Math.max(0, normBotY - normTopY) : 0;

  const yTicks = Array.from({ length: 5 }, (_, idx) => {
    const frac = idx / 4;
    const raw = displayMinY + displayRangeY * frac;
    return Number.isInteger(raw) ? raw : Math.round(raw * 10) / 10;
  });

  const seriesColor = config.color || THEME_COLORS.primary;
  const latestValue = activeMetricData?.latest_value;
  const isOutOfClinicalRef =
    hasNormalRef &&
    typeof latestValue === 'number' &&
    (latestValue < config.normalMin || latestValue > config.normalMax);

  const rawRightLabels = [];
  if (hasStdBand) {
    rawRightLabels.push(
      { key: 'plus2s', targetY: upperBandY, text: `+2σ (${upperTolerance.toFixed(1)})`, color: THEME_COLORS.primary },
      { key: 'mean', targetY: meanY, text: `Baseline μ (${mean.toFixed(1)})`, color: THEME_COLORS.textMuted },
      { key: 'minus2s', targetY: lowerBandY, text: `-2σ (${lowerTolerance.toFixed(1)})`, color: THEME_COLORS.primary }
    );
  } else {
    rawRightLabels.push(
      { key: 'mean', targetY: meanY, text: `Observed μ (${mean.toFixed(1)})`, color: THEME_COLORS.textMuted }
    );
  }
  if (hasNormalRef) {
    rawRightLabels.push(
      { key: 'normMax', targetY: normTopY, text: `Ref Max (${config.normalMax})`, color: THEME_COLORS.successText },
      { key: 'normMin', targetY: normBotY, text: `Ref Min (${config.normalMin})`, color: THEME_COLORS.successText }
    );
  }
  const rightLabels = resolveLabelPositions(rawRightLabels, padding.top + 8, padding.top + chartH - 4, 15);

  const xStep = series.length > 8 ? Math.ceil(series.length / 7) : 1;

  return (
    <div
      className="card dashboard-stack"
      style={{ gap: '16px' }}
      role="region"
      aria-label="Longitudinal Vitals Trend Chart"
    >
      <div className="workspace-header">
        <div>
          <div className="card-title">
            <Activity size={20} color="var(--primary)" aria-hidden="true" />
            <h3 style={{ margin: 0, fontSize: '1.125rem', fontWeight: 700, color: 'var(--text)' }}>
              Longitudinal Vitals Trend Analysis
            </h3>
          </div>
          <p className="workspace-subheading" style={{ marginTop: '4px' }}>
            Statistical z-score &amp; linear least-squares regression over historical visits (±2σ tolerance band)
          </p>
        </div>

        <div className="action-row">
          {availableKeys.map((k) => {
            const btnConfig = VITAL_CHART_CONFIG[k] || { label: formatMetricFallbackLabel(k) };
            const isSelected = effectiveKey === k;
            const hasAlert = Boolean(metrics[k]?.is_anomaly || isMetricOutOfClinicalRef(k, metrics[k]?.latest_value));
            return (
              <button
                key={k}
                type="button"
                aria-pressed={isSelected}
                className={`btn btn-sm ${isSelected ? 'btn-primary' : 'btn-secondary'}`}
                style={{ borderRadius: 'var(--radius-pill)' }}
                onClick={() => {
                  setSelectedMetric(k);
                  setHoveredPoint(null);
                }}
              >
                <span>{btnConfig.label}</span>
                {hasAlert && (
                  <span
                    aria-hidden="true"
                    style={{
                      width: '7px',
                      height: '7px',
                      borderRadius: '50%',
                      background: isSelected ? THEME_COLORS.surface : THEME_COLORS.danger
                    }}
                  />
                )}
              </button>
            );
          })}
        </div>
      </div>

      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          gap: '14px',
          padding: '8px 12px',
          background: 'var(--surface-muted)',
          borderRadius: 'var(--radius-sm)',
          fontSize: '0.75rem',
          color: 'var(--text-muted)'
        }}
      >
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontWeight: 600, color: 'var(--text)' }}>
          <span style={{ width: '14px', height: '3px', borderRadius: '2px', background: seriesColor }} />
          Observed {config.label} ({config.unit})
        </span>
        {series.length >= 2 && (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '16px', height: 0, borderTop: `2px dashed ${THEME_COLORS.warning}` }} />
            OLS Linear Trend ({slope >= 0 ? `+${slope}` : slope}/visit)
          </span>
        )}
        {hasStdBand && (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '12px', height: '12px', borderRadius: '2px', background: 'rgba(37, 99, 235, 0.14)', border: '1px dashed rgba(37, 99, 235, 0.45)' }} />
            ±2σ Band ({lowerTolerance.toFixed(1)}–{upperTolerance.toFixed(1)})
          </span>
        )}
        {hasNormalRef && (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '12px', height: '12px', borderRadius: '2px', background: 'rgba(22, 163, 74, 0.12)', border: '1px dashed rgba(22, 163, 74, 0.45)' }} />
            Clinical Normal ({config.normalMin}–{config.normalMax} {config.unit})
          </span>
        )}
        {series.length === 1 && (
          <span className="badge badge-warning">
            Single Visit (n = 1) — add ≥2 dated scans to compute ±2σ dispersion &amp; OLS slope
          </span>
        )}
        {isOutOfClinicalRef && (
          <span className="badge badge-danger">
            {latestValue > config.normalMax ? 'Above Reference Range' : 'Below Reference Range'}
          </span>
        )}
      </div>

      <div style={{ position: 'relative', width: '100%' }}>
        <svg
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={`${config.label} longitudinal trend chart with ${series.length} observations`}
          style={{ width: '100%', height: 'auto', display: 'block' }}
        >
          {config.unit && (
            <text
              x={padding.left - 8}
              y={padding.top - 10}
              textAnchor="end"
              fontSize="10"
              fontWeight="600"
              fill={THEME_COLORS.textMuted}
            >
              {config.unit}
            </text>
          )}

          {yTicks.map((tickVal, i) => {
            const yPos = scaleY(tickVal);
            return (
              <g key={`ytick-${i}`}>
                <line
                  x1={padding.left}
                  y1={yPos}
                  x2={padding.left + chartW}
                  y2={yPos}
                  stroke={THEME_COLORS.border}
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <text
                  x={padding.left - 10}
                  y={yPos + 4}
                  textAnchor="end"
                  fontSize="11"
                  fill={THEME_COLORS.textMuted}
                  fontFamily="inherit"
                >
                  {tickVal}
                </text>
              </g>
            );
          })}

          {hasNormalRef && normHeight > 0 && (
            <rect
              x={padding.left}
              y={normTopY}
              width={chartW}
              height={normHeight}
              fill="rgba(22, 163, 74, 0.08)"
              stroke="rgba(22, 163, 74, 0.35)"
              strokeWidth="1"
              strokeDasharray="3 3"
            />
          )}

          {hasStdBand && (
            <polygon
              points={bandPolygon}
              fill="rgba(37, 99, 235, 0.09)"
              stroke="rgba(37, 99, 235, 0.35)"
              strokeWidth="1"
              strokeDasharray="4 4"
            />
          )}

          <line
            x1={padding.left}
            y1={meanY}
            x2={padding.left + chartW}
            y2={meanY}
            stroke={THEME_COLORS.textMuted}
            strokeWidth="1.5"
            strokeDasharray="4 4"
          />

          <line
            x1={padding.left}
            y1={padding.top}
            x2={padding.left}
            y2={padding.top + chartH}
            stroke={THEME_COLORS.borderStrong}
            strokeWidth="1.2"
          />
          <line
            x1={padding.left}
            y1={padding.top + chartH}
            x2={padding.left + chartW}
            y2={padding.top + chartH}
            stroke={THEME_COLORS.borderStrong}
            strokeWidth="1.2"
          />

          {rightLabels.map((lbl) => (
            <g key={lbl.key}>
              <line
                x1={padding.left + chartW + 2}
                y1={Math.max(padding.top, Math.min(padding.top + chartH, lbl.targetY))}
                x2={padding.left + chartW + 8}
                y2={lbl.y}
                stroke={lbl.color}
                strokeWidth="1"
                strokeOpacity="0.6"
              />
              <text
                x={padding.left + chartW + 12}
                y={lbl.y + 3}
                textAnchor="start"
                fontSize="10"
                fill={lbl.color}
                fontWeight="600"
              >
                {lbl.text}
              </text>
            </g>
          ))}

          {series.length >= 2 && (
            <line
              x1={scaleX(0)}
              y1={scaleY(regStartVal)}
              x2={scaleX(series.length - 1)}
              y2={scaleY(regEndVal)}
              stroke={THEME_COLORS.warning}
              strokeWidth="2"
              strokeDasharray="6 4"
            />
          )}

          {series.length > 1 && (
            <polyline
              points={linePoints}
              fill="none"
              stroke={seriesColor}
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}

          {series.map((pt, idx) => {
            const cx = scaleX(idx);
            const cy = scaleY(pt.value);
            const ptVal = Number(pt.value);
            const ptOutOfRef = hasNormalRef && (ptVal < config.normalMin || ptVal > config.normalMax);
            const ptAnomaly = Boolean(pt.is_anomaly || Math.abs(pt.z_score) >= 2.0);
            const highlightDanger = ptAnomaly || (series.length === 1 && ptOutOfRef);
            const showXLabel = idx === 0 || idx === series.length - 1 || idx % xStep === 0;
            const regYAtPoint = series.length >= 2 ? scaleY(regStartVal + slope * idx) : null;
            const olsNearAbove = regYAtPoint !== null && regYAtPoint < cy && cy - regYAtPoint <= 24;
            const labelAbove = cy > padding.top + 22 && (!olsNearAbove || cy + 20 > padding.top + chartH);

            return (
              <g
                key={`pt-${idx}`}
                tabIndex={0}
                role="button"
                aria-label={`${pt.date || `Visit ${idx + 1}`}: ${pt.value} ${config.unit}, z-score ${pt.z_score}`}
                onMouseEnter={() => setHoveredPoint({ ...pt, index: idx, cx, cy, ptOutOfRef })}
                onMouseLeave={() => setHoveredPoint(null)}
                onFocus={() => setHoveredPoint({ ...pt, index: idx, cx, cy, ptOutOfRef })}
                onBlur={() => setHoveredPoint(null)}
                style={{ cursor: 'pointer', outline: 'none' }}
              >
                {highlightDanger && (
                  <circle
                    cx={cx}
                    cy={cy}
                    r="12"
                    fill="rgba(220, 38, 38, 0.18)"
                    stroke="rgba(220, 38, 38, 0.45)"
                    strokeWidth="1"
                  />
                )}
                <circle
                  cx={cx}
                  cy={cy}
                  r={highlightDanger ? '6.5' : '4.5'}
                  fill={highlightDanger ? THEME_COLORS.danger : seriesColor}
                  stroke={THEME_COLORS.surface}
                  strokeWidth="2"
                />
                {series.length <= 8 && (
                  <text
                    x={cx}
                    y={labelAbove ? cy - 11 : cy + 16}
                    textAnchor="middle"
                    fontSize="10.5"
                    fontWeight="700"
                    fill={highlightDanger ? THEME_COLORS.dangerText : THEME_COLORS.text}
                    stroke="#FFFFFF"
                    strokeWidth="3.5"
                    style={{ paintOrder: 'stroke' }}
                  >
                    {pt.value}
                  </text>
                )}
                {showXLabel && (
                  <text
                    x={cx}
                    y={padding.top + chartH + 20}
                    textAnchor="middle"
                    fontSize="11"
                    fill={THEME_COLORS.textMuted}
                    fontFamily="inherit"
                  >
                    {pt.date ? (series.length <= 4 ? pt.date : pt.date.slice(5)) : `V${idx + 1}`}
                  </text>
                )}
              </g>
            );
          })}

          {hoveredPoint && (
            <g>
              <line
                x1={hoveredPoint.cx}
                y1={padding.top}
                x2={hoveredPoint.cx}
                y2={padding.top + chartH}
                stroke={THEME_COLORS.borderStrong}
                strokeWidth="1"
                strokeDasharray="2 2"
              />
            </g>
          )}
        </svg>

        {hoveredPoint && (
          <div
            className="vitals-tooltip"
            style={{
              top: `${Math.max(4, Math.min(62, Math.round(((hoveredPoint.cy - 68) / height) * 100)))}%`,
              left: `${Math.max(4, Math.min(62, Math.round(((hoveredPoint.cx + 12) / width) * 100)))}%`
            }}
          >
            <div style={{ fontWeight: 600, color: '#CBD5E1', marginBottom: '2px' }}>
              {hoveredPoint.date}
            </div>
            <div style={{ fontSize: '0.875rem', fontWeight: 700 }}>
              {hoveredPoint.value} {config.unit}
            </div>
            <div style={{ color: (hoveredPoint.is_anomaly || hoveredPoint.ptOutOfRef) ? '#FCA5A5' : '#86EFAC', marginTop: '2px' }}>
              z-score: {hoveredPoint.z_score > 0 ? `+${hoveredPoint.z_score}` : hoveredPoint.z_score}
              {hoveredPoint.is_anomaly
                ? ' (Statistical Anomaly)'
                : hoveredPoint.ptOutOfRef
                  ? ' (Outside Reference)'
                  : ' (Normal)'}
            </div>
          </div>
        )}
      </div>

      <div className="metric-summary-grid">
        <div>
          <span className="profile-field-label">Latest Value</span>
          <div
            className="tabular-nums"
            style={{
              fontSize: '1.125rem',
              fontWeight: 700,
              color: (isAnomaly || isOutOfClinicalRef) ? 'var(--danger-text)' : 'var(--text)'
            }}
          >
            {activeMetricData?.latest_value ?? '—'} {config.unit}
          </div>
        </div>

        <div>
          <span className="profile-field-label">
            Baseline Mean (<span style={{ textTransform: 'none' }}>μ</span>)
          </span>
          <div className="tabular-nums" style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text)' }}>
            {mean} {config.unit}
          </div>
        </div>

        <div>
          <span className="profile-field-label">
            Standard Dev (<span style={{ textTransform: 'none' }}>σ</span>)
          </span>
          <div className="tabular-nums" style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text)' }}>
            ±{std}
          </div>
        </div>

        <div>
          <span className="profile-field-label">Latest z-score</span>
          <div
            className="tabular-nums"
            style={{
              fontSize: '1.125rem',
              fontWeight: 700,
              color: isAnomaly ? 'var(--danger-text)' : 'var(--success-text)'
            }}
          >
            {zScore > 0 ? `+${zScore}` : zScore}
          </div>
        </div>

        <div>
          <span className="profile-field-label">Slope / Visit</span>
          <div
            className="tabular-nums"
            style={{
              fontSize: '1.125rem',
              fontWeight: 600,
              color: 'var(--text)',
              display: 'flex',
              alignItems: 'center',
              gap: '4px'
            }}
          >
            {slope > 0 ? (
              <TrendingUp size={16} color="var(--primary)" aria-hidden="true" />
            ) : slope < 0 ? (
              <TrendingDown size={16} color="var(--primary)" aria-hidden="true" />
            ) : (
              <Minus size={16} aria-hidden="true" />
            )}
            <span>{slope}</span>
          </div>
        </div>

        <div>
          <span className="profile-field-label">Sample &amp; Confidence</span>
          <div style={{ fontSize: '0.875rem', fontWeight: 600, color: 'var(--text)', marginTop: '2px' }}>
            n = {series.length} ·{' '}
            <span style={{ color: confidence === 'high' ? 'var(--success-text)' : 'var(--warning-text)', textTransform: 'capitalize' }}>
              {confidence}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
