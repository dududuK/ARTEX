"use client";
import * as React from "react";

import { RefreshCwIcon, ShieldIcon } from "lucide-react";

import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { useDateLocale } from "@/i18n/use-date-locale";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { ThreatModelDetail, ThreatModelSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

export function ThreatModelTab({ taskId }: { taskId: string }) {
  const { ui } = useUITranslation();
  const { locale } = useDateLocale();
  const [items, setItems] = React.useState<ThreatModelSummary[] | null>(null);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [detail, setDetail] = React.useState<ThreatModelDetail | null>(null);
  const [error, setError] = React.useState("");
  const [refreshVersion, setRefreshVersion] = React.useState(0);

  const formatTime = React.useCallback(
    (value: string) => new Date(value).toLocaleString(locale === "en" ? "en-US" : "zh-CN"),
    [locale],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshVersion intentionally retriggers loading.
  React.useEffect(() => {
    let disposed = false;
    async function load() {
      try {
        const result = await api.threatModels(taskId);
        if (disposed) return;
        setItems(result.items);
        setSelectedId((current) =>
          result.items.some((item) => item.id === current) ? current : (result.items[0]?.id ?? null),
        );
        setError("");
      } catch (e) {
        if (!disposed) setError((e as Error).message);
      }
    }
    void load();
    return () => {
      disposed = true;
    };
  }, [taskId, refreshVersion]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshVersion intentionally retriggers loading.
  React.useEffect(() => {
    if (selectedId === null) {
      setDetail(null);
      return;
    }
    let disposed = false;
    async function load() {
      try {
        const result = await api.threatModel(taskId, selectedId as number);
        if (!disposed) setDetail(result);
      } catch (e) {
        if (!disposed) setError((e as Error).message);
      }
    }
    void load();
    return () => {
      disposed = true;
    };
  }, [taskId, selectedId, refreshVersion]);

  if (error && items === null) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{ui("threatModel.loadFailed", { message: error })}</AlertDescription>
      </Alert>
    );
  }
  if (items === null) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }
  if (items.length === 0) {
    return (
      <Empty>
        <EmptyHeader>
          <EmptyMedia variant="icon">
            <ShieldIcon />
          </EmptyMedia>
          <EmptyTitle>{ui("threatModel.empty")}</EmptyTitle>
          <EmptyDescription>{ui("threatModel.emptyHelp")}</EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <p className="text-muted-foreground text-sm">{ui("threatModel.readOnly")}</p>
        <Button variant="outline" size="sm" onClick={() => setRefreshVersion((v) => v + 1)}>
          <RefreshCwIcon className="size-4" />
          {ui("threatModel.refresh")}
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{ui("threatModel.loadFailed", { message: error })}</AlertDescription>
        </Alert>
      ) : null}
      <div className="grid gap-4 lg:grid-cols-[320px_1fr]">
        <div className="space-y-2">
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setSelectedId(item.id)}
              className={cn(
                "w-full rounded-lg border p-3 text-left transition-colors",
                item.id === selectedId ? "border-primary bg-accent" : "hover:bg-accent/50",
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-medium text-sm">{item.target || item.target_key}</span>
                {item.amendment_count > 0 ? <Badge variant="secondary">{item.amendment_count}</Badge> : null}
              </div>
              <p className="mt-1 line-clamp-2 text-muted-foreground text-xs">{item.excerpt}</p>
              <p className="mt-2 text-muted-foreground text-xs">
                {ui("threatModel.byline", { author: item.author, time: formatTime(item.updated_at) })}
              </p>
            </button>
          ))}
        </div>
        {detail ? (
          <Card>
            <CardHeader>
              <CardTitle className="break-all">{detail.target || detail.target_key}</CardTitle>
              <CardDescription>
                {ui("threatModel.createdBy", { author: detail.author, time: formatTime(detail.created_at) })}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-6">
              <Markdown text={detail.content} />
              <Separator />
              <div className="space-y-3">
                <h3 className="font-medium text-sm">
                  {ui("threatModel.amendments", { count: detail.amendments.length })}
                </h3>
                {detail.amendments.length === 0 ? (
                  <p className="text-muted-foreground text-sm">{ui("threatModel.noAmendments")}</p>
                ) : (
                  <ol className="space-y-4 border-l pl-4">
                    {detail.amendments.map((amendment) => (
                      <li
                        key={`${amendment.created_at}-${amendment.author}-${amendment.text.slice(0, 32)}`}
                        className="relative"
                      >
                        <span className="absolute top-1.5 -left-[21px] size-2 rounded-full bg-primary" />
                        <p className="text-muted-foreground text-xs">
                          {ui("threatModel.byline", {
                            author: amendment.author,
                            time: formatTime(amendment.created_at),
                          })}
                        </p>
                        <Markdown text={amendment.text} />
                      </li>
                    ))}
                  </ol>
                )}
              </div>
            </CardContent>
          </Card>
        ) : (
          <Skeleton className="h-64 w-full" />
        )}
      </div>
    </div>
  );
}
