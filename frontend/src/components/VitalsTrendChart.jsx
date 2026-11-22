import React, { useState } from 'react';
import { Activity, AlertTriangle, CheckCircle2, TrendingUp, TrendingDown, Minus } from 'lucide-react';

const METRIC_CONFIGS = {
  heart_rate: { label: 'Heart Rate', unit: 'bpm', color: '#2563EB', normalMin: 60, normalMax: 100 },
  systolic_bp: { label: 'Systolic BP', unit: 'mmHg', color: '#0D9488', normalMin: 90, normalMax: 130 },
  diastolic_bp: { label: 'Diastolic BP', unit: 'mmHg', color: '#0284C7', normalMin: 60, normalMax: 85 },
  spo2: { label: 'SpO2', unit: '%', color: '#16A34A', normalMin: 95, normalMax: 100 },
  temperature: { label: 'Temperature', unit: '°C', color: '#D97706', normalMin: 36.1, normalMax: 37.5 },
  glucose: { label: 'Glucose', unit: 'mg/dL', color: '#9333EA', normalMin: 70, normalMax: 140 }
};

export default function VitalsTrendChart({ analysisData, visits = [] }) {
  const metrics = analysisData?.metrics || {};
  const availableKeys = Object.keys(metrics).filter(k => metrics[k]?.series?.length > 0);
  const initialKey = availableKeys.includes('heart_rate') ? 'heart_rate' : (availableKeys[0] || 'heart_rate');

  const [selectedMetric, setSelectedMetric] = useState(initialKey);
  const [hoveredPoint, setHoveredPoint] = useState(null);

  if (availableKeys.length === 0) {
    return (
      <div
        className="card"
        style={{
          padding: '24px',
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          gap: '12px',
          background: '#FFFFFF',
          borderRadius: '12px',
          border: '1px solid var(--border, #E2E8F0)',
          textAlign: 'center',
          color: 'var(--text-muted, #475569)'
        }}
      >
        <Activity size={28} color="var(--text-muted, #94A3B8)" />
        <div style={{ fontWeight: 600, fontSize: '0.9375rem', color: 'var(--text, #0F172A)' }}>
          No Longitudinal Vitals Detected in Record
        </div>
        <div style={{ fontSize: '0.8125rem', maxWidth: '420px', lineHeight: 1.5 }}>
          No physiological biometrics were identified in this document. Biometric trend analysis will automatically visualize when clinical reports include recorded vital signs.
        </div>
      </div>
    );
  }

  const activeMetricData = metrics[selectedMetric];
  const config = METRIC_CONFIGS[selectedMetric] || {
    label: selectedMetric,
    unit: '',
    color: '#2563EB',
    normalMin: 0,
    normalMax: 100
  };

  const series = activeMetricData?.series || [];
  const mean = activeMetricData?.mean ?? 0;
  const std = activeMetricData?.std ?? 0;
  const zScore = activeMetricData?.z_score ?? 0;
  const slope = activeMetricData?.slope ?? 0;
  const confidence = activeMetricData?.confidence || 'low';
  const isAnomaly = activeMetricData?.is_anomaly || false;

  const width = 680;
  const height = 280;
  const padding = { top: 35, right: 35, bottom: 45, left: 60 };
  const chartW = width - padding.left - padding.right;
  const chartH = height - padding.top - padding.bottom;

  const upperTolerance = mean + 2 * std;
  const lowerTolerance = Math.max(0, mean - 2 * std);

  const allYValues = [
    ...series.map(s => s.value),
    mean,
    upperTolerance,
    lowerTolerance
  ].filter(v => typeof v === 'number' && !isNaN(v));

  const minY = allYValues.length ? Math.min(...allYValues) : 0;
  const maxY = allYValues.length ? Math.max(...allYValues) : 100;
  const rangeY = (maxY - minY) || 1;
  const displayMinY = Math.max(0, Math.floor(minY - rangeY * 0.15));
  const displayMaxY = Math.ceil(maxY + rangeY * 0.15);
  const displayRangeY = (displayMaxY - displayMinY) || 1;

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

  const yTicks = [
    displayMinY,
    Math.round(displayMinY + displayRangeY * 0.33),
    Math.round(displayMinY + displayRangeY * 0.66),
    displayMaxY
  ];

  return (
    <div
      className="card"
      style={{
        padding: '24px',
        display: 'flex',
        flexDirection: 'column',
        gap: '20px',
        background: '#FFFFFF',
        borderRadius: '12px',
        border: '1px solid var(--border, #E2E8F0)'
      }}
      role="region"
      aria-label="Longitudinal Vitals Trend Chart"
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Activity size={20} color="var(--primary, #2563EB)" />
            <h3 style={{ margin: 0, fontSize: '1.125rem', fontWeight: 700, color: 'var(--text, #0F172A)' }}>
              Longitudinal Vitals Trend Analysis
            </h3>
          </div>
          <p style={{ margin: '4px 0 0', fontSize: '0.8125rem', color: 'var(--text-muted, #475569)' }}>
            Statistical z-score & linear least-squares regression over historical visits (±2σ tolerance band)
          </p>
        </div>

        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
          {availableKeys.map(k => {
            const btnConfig = METRIC_CONFIGS[k] || { label: k };
            const isSelected = selectedMetric === k;
            const hasAnomaly = metrics[k]?.is_anomaly;
            return (
              <button
                key={k}
                onClick={() => {
                  setSelectedMetric(k);
                  setHoveredPoint(null);
                }}
                style={{
                  padding: '6px 12px',
                  borderRadius: '9999px',
                  border: isSelected ? '1px solid var(--primary, #2563EB)' : '1px solid var(--border, #E2E8F0)',
                  background: isSelected ? 'rgba(37, 99, 235, 0.08)' : '#FFFFFF',
                  color: isSelected ? 'var(--primary, #2563EB)' : 'var(--text, #0F172A)',
                  fontWeight: isSelected ? 600 : 500,
                  fontSize: '0.8125rem',
                  cursor: 'pointer',
                  display: 'flex',
                  alignItems: 'center',
                  gap: '6px',
                  transition: 'all 0.15s ease'
                }}
              >
                {btnConfig.label}
                {hasAnomaly && (
                  <span
                    style={{
                      width: '7px',
                      height: '7px',
                      borderRadius: '50%',
                      background: 'var(--danger, #DC2626)'
                    }}
                  />
                )}
              </button>
            );
          })}
        </div>
      </div>

      <div style={{ position: 'relative', width: '100%', overflowX: 'auto' }}>
        <svg
          viewBox={`0 0 ${width} ${height}`}
          style={{ width: '100%', height: 'auto', minWidth: '580px', display: 'block' }}
        >
          {yTicks.map((tickVal, i) => {
            const yPos = scaleY(tickVal);
            return (
              <g key={`ytick-${i}`}>
                <line
                  x1={padding.left}
                  y1={yPos}
                  x2={padding.left + chartW}
                  y2={yPos}
                  stroke="var(--border, #E2E8F0)"
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <text
                  x={padding.left - 10}
                  y={yPos + 4}
                  textAnchor="end"
                  fontSize="11"
                  fill="var(--text-muted, #475569)"
                  fontFamily="inherit"
                >
                  {tickVal}
                </text>
              </g>
            );
          })}

          <polygon
            points={bandPolygon}
            fill="rgba(37, 99, 235, 0.07)"
            stroke="rgba(37, 99, 235, 0.25)"
            strokeWidth="1"
            strokeDasharray="4 4"
          />

          <line
            x1={padding.left}
            y1={meanY}
            x2={padding.left + chartW}
            y2={meanY}
            stroke="var(--text-muted, #64748B)"
            strokeWidth="1.5"
            strokeDasharray="4 4"
          />

          <text
            x={padding.left + chartW - 6}
            y={upperBandY - 6}
            textAnchor="end"
            fontSize="10"
            fill="var(--text-muted, #64748B)"
            fontWeight="500"
          >
            +2σ Band ({upperTolerance.toFixed(1)})
          </text>
          <text
            x={padding.left + chartW - 6}
            y={meanY - 6}
            textAnchor="end"
            fontSize="10"
            fill="var(--text-muted, #64748B)"
            fontWeight="500"
          >
            Baseline μ ({mean.toFixed(1)})
          </text>
          <text
            x={padding.left + chartW - 6}
            y={lowerBandY + 14}
            textAnchor="end"
            fontSize="10"
            fill="var(--text-muted, #64748B)"
            fontWeight="500"
          >
            -2σ Band ({lowerTolerance.toFixed(1)})
          </text>

          {series.length > 1 && (
            <polyline
              points={linePoints}
              fill="none"
              stroke="var(--primary, #2563EB)"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}

          {series.map((pt, idx) => {
            const cx = scaleX(idx);
            const cy = scaleY(pt.value);
            const ptAnomaly = pt.is_anomaly || Math.abs(pt.z_score) >= 2.0;

            return (
              <g
                key={`pt-${idx}`}
                onMouseEnter={() => setHoveredPoint({ ...pt, index: idx, cx, cy })}
                onMouseLeave={() => setHoveredPoint(null)}
                style={{ cursor: 'pointer' }}
              >
                {ptAnomaly && (
                  <circle
                    cx={cx}
                    cy={cy}
                    r="12"
                    fill="rgba(220, 38, 38, 0.2)"
                    stroke="none"
                  />
                )}
                <circle
                  cx={cx}
                  cy={cy}
                  r={ptAnomaly ? '6.5' : '4.5'}
                  fill={ptAnomaly ? 'var(--danger, #DC2626)' : 'var(--primary, #2563EB)'}
                  stroke="#FFFFFF"
                  strokeWidth="2"
                />
                <text
                  x={cx}
                  y={padding.top + chartH + 20}
                  textAnchor="middle"
                  fontSize="11"
                  fill="var(--text-muted, #475569)"
                  fontFamily="inherit"
                >
                  {pt.date ? pt.date.slice(5) : `V${idx + 1}`}
                </text>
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
                stroke="var(--text-muted, #94A3B8)"
                strokeWidth="1"
                strokeDasharray="2 2"
              />
            </g>
          )}
        </svg>

        {hoveredPoint && (
          <div
            style={{
              position: 'absolute',
              top: `${Math.max(10, hoveredPoint.cy - 75)}px`,
              left: `${Math.min(hoveredPoint.cx + 15, width - 180)}px`,
              background: '#0F172A',
              color: '#FFFFFF',
              padding: '8px 12px',
              borderRadius: '6px',
              fontSize: '0.75rem',
              boxShadow: 'var(--shadow-md, 0 4px 12px rgba(15, 23, 42, 0.15))',
              pointerEvents: 'none',
              zIndex: 10,
              minWidth: '140px'
            }}
          >
            <div style={{ fontWeight: 600, color: '#94A3B8', marginBottom: '2px' }}>
              {hoveredPoint.date}
            </div>
            <div style={{ fontSize: '0.875rem', fontWeight: 700 }}>
              {hoveredPoint.value} {config.unit}
            </div>
            <div style={{ color: hoveredPoint.is_anomaly ? '#FCA5A5' : '#86EFAC', marginTop: '2px' }}>
              z-score: {hoveredPoint.z_score > 0 ? `+${hoveredPoint.z_score}` : hoveredPoint.z_score}
              {hoveredPoint.is_anomaly ? ' (Anomaly!)' : ' (Normal)'}
            </div>
          </div>
        )}
      </div>

      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))',
          gap: '12px',
          background: 'var(--canvas, #F8FAFC)',
          padding: '14px',
          borderRadius: '8px',
          border: '1px solid var(--border, #E2E8F0)'
        }}
      >
        <div>
          <span style={{ fontSize: '0.6875rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
            Latest Value
          </span>
          <div style={{ fontSize: '1.125rem', fontWeight: 700, color: isAnomaly ? 'var(--danger-text, #B91C1C)' : 'var(--text, #0F172A)', fontVariantNumeric: 'tabular-nums' }}>
            {activeMetricData?.latest_value ?? '—'} {config.unit}
          </div>
        </div>

        <div>
          <span style={{ fontSize: '0.6875rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
            Baseline Mean (μ)
          </span>
          <div style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text, #0F172A)', fontVariantNumeric: 'tabular-nums' }}>
            {mean} {config.unit}
          </div>
        </div>

        <div>
          <span style={{ fontSize: '0.6875rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
            Standard Dev (σ)
          </span>
          <div style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text, #0F172A)', fontVariantNumeric: 'tabular-nums' }}>
            ±{std}
          </div>
        </div>

        <div>
          <span style={{ fontSize: '0.6875rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
            Latest z-score
          </span>
          <div
            style={{
              fontSize: '1.125rem',
              fontWeight: 700,
              color: isAnomaly ? 'var(--danger-text, #B91C1C)' : 'var(--success-text, #15803D)',
              fontVariantNumeric: 'tabular-nums'
            }}
          >
            {zScore > 0 ? `+${zScore}` : zScore}
          </div>
        </div>

        <div>
          <span style={{ fontSize: '0.6875rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
            Slope / Visit
          </span>
          <div style={{ fontSize: '1.125rem', fontWeight: 600, color: 'var(--text, #0F172A)', display: 'flex', alignItems: 'center', gap: '4px', fontVariantNumeric: 'tabular-nums' }}>
            {slope > 0 ? <TrendingUp size={16} color="var(--primary, #2563EB)" /> : slope < 0 ? <TrendingDown size={16} color="var(--primary, #2563EB)" /> : <Minus size={16} />}
            {slope}
          </div>
        </div>

        <div>
          <span style={{ fontSize: '0.6875rem', color: 'var(--text-muted, #475569)', textTransform: 'uppercase', fontWeight: 600 }}>
            Sample & Confidence
          </span>
          <div style={{ fontSize: '0.875rem', fontWeight: 600, color: 'var(--text, #0F172A)', marginTop: '2px' }}>
            n = {series.length} · <span style={{ color: confidence === 'high' ? 'var(--success-text, #15803D)' : 'var(--warning-text, #B45309)', textTransform: 'capitalize' }}>{confidence}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
