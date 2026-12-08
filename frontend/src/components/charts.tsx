"use client";

// Chart conventions (dataviz method): one validated series hue (--series-1) for single-series charts,
// thin marks (bars <= 20px, 4px rounded data-end, square at the baseline; 2px lines; 8px markers with a
// surface ring), solid hairline grid, text tokens for every label, hover tooltip on every mark, and a
// table view so no value is gated behind hover or colour.

import * as React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  LabelList,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export interface Datum {
  label: string;
  value: number;
}

function ChartTooltip({ active, payload, format }: { active?: boolean; payload?: any[]; format: (v: number) => string }) {
  if (!active || !payload?.length) return null;
  const p = payload[0];
  return (
    <div className="rounded-md border border-border bg-surface px-3 py-2 text-xs shadow-lg">
      <p className="text-sm font-semibold text-text tabular">{format(Number(p.value))}</p>
      <p className="mt-0.5 flex items-center gap-1.5 text-text-secondary">
        <span className="inline-block h-0.5 w-3 rounded" style={{ background: "var(--series-1)" }} aria-hidden />
        {p.payload.label}
      </p>
    </div>
  );
}

export function ChartCard({
  title,
  description,
  data,
  valueLabel,
  format,
  children,
}: {
  title: string;
  description?: string;
  data: Datum[];
  valueLabel: string;
  format: (v: number) => string;
  children: React.ReactNode;
}) {
  return (
    <Card>
      <Tabs defaultValue="chart">
        <CardHeader>
          <div>
            <CardTitle>{title}</CardTitle>
            {description ? <CardDescription>{description}</CardDescription> : null}
          </div>
          <TabsList aria-label={`${title} view`}>
            <TabsTrigger value="chart">Chart</TabsTrigger>
            <TabsTrigger value="table">Table</TabsTrigger>
          </TabsList>
        </CardHeader>
        <CardContent className="pt-2">
          <TabsContent value="chart" className="mt-2">
            {children}
          </TabsContent>
          <TabsContent value="table" className="mt-2">
            <Table>
              <THead>
                <TR>
                  <TH>Item</TH>
                  <TH className="text-right">{valueLabel}</TH>
                </TR>
              </THead>
              <TBody>
                {data.map((d) => (
                  <TR key={d.label}>
                    <TD>{d.label}</TD>
                    <TD className="text-right tabular">{format(d.value)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </TabsContent>
        </CardContent>
      </Tabs>
    </Card>
  );
}

/** Ranked horizontal bars, one hue, largest first: compare magnitudes across nominal categories. */
export function RankedBars({ data, format }: { data: Datum[]; format: (v: number) => string }) {
  const sorted = [...data].sort((a, b) => b.value - a.value);
  const height = sorted.length * 34 + 16;
  return (
    <div style={{ height }} role="img" aria-label={sorted.map((d) => `${d.label}: ${format(d.value)}`).join("; ")}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={sorted} layout="vertical" margin={{ top: 0, right: 84, bottom: 0, left: 0 }} barCategoryGap={8}>
          <CartesianGrid horizontal={false} strokeWidth={1} />
          <XAxis type="number" hide domain={[0, "dataMax"]} />
          <YAxis
            type="category"
            dataKey="label"
            width={170}
            tickLine={false}
            axisLine={{ stroke: "var(--chart-axis)" }}
            tick={{ fontSize: 12 }}
          />
          <Tooltip cursor={{ fill: "var(--surface-muted)" }} content={<ChartTooltip format={format} />} />
          <Bar dataKey="value" fill="var(--series-1)" barSize={20} radius={[0, 4, 4, 0]} isAnimationActive={false}>
            <LabelList dataKey="value" position="right" formatter={(v: unknown) => format(Number(v))} className="fill-[var(--text-secondary)] text-xs" />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Single-series trend over ordered points (e.g. batches over time). */
export function TrendLine({ data, format, height = 220 }: { data: Datum[]; format: (v: number) => string; height?: number }) {
  const last = data[data.length - 1];
  return (
    <div style={{ height }} role="img" aria-label={data.map((d) => `${d.label}: ${format(d.value)}`).join("; ")}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 12, right: 56, bottom: 4, left: 4 }}>
          <CartesianGrid vertical={false} strokeWidth={1} />
          <XAxis dataKey="label" tickLine={false} axisLine={{ stroke: "var(--chart-axis)" }} tick={{ fontSize: 11 }} />
          <YAxis tickLine={false} axisLine={false} width={64} tickFormatter={(v) => format(Number(v))} tick={{ fontSize: 11 }} />
          <Tooltip
            cursor={{ stroke: "var(--chart-axis)", strokeWidth: 1 }}
            content={<ChartTooltip format={format} />}
          />
          <Line
            type="monotone"
            dataKey="value"
            stroke="var(--series-1)"
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            dot={{ r: 4, fill: "var(--series-1)", stroke: "var(--surface)", strokeWidth: 2 }}
            activeDot={{ r: 5, fill: "var(--series-1)", stroke: "var(--surface)", strokeWidth: 2 }}
            isAnimationActive={false}
          >
            {last ? (
              <LabelList
                dataKey="value"
                content={(props: any) =>
                  props.index === data.length - 1 ? (
                    <text x={Number(props.x) + 10} y={Number(props.y) + 4} className="fill-[var(--text-secondary)] text-xs">
                      {format(Number(props.value))}
                    </text>
                  ) : null
                }
              />
            ) : null}
          </Line>
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}
