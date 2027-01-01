"use client";

import { useRef, type CSSProperties, type MouseEvent } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import type {
  DataTableClassNames,
  DataTableColumn,
  DataTableSortState,
  DataTableVirtualizationOptions,
} from "./DataTable";
import { SortDirectionIndicator } from "./DataTable";

const SR_ONLY_STYLE: CSSProperties = {
  position: "absolute",
  width: "1px",
  height: "1px",
  padding: 0,
  margin: "-1px",
  overflow: "hidden",
  clip: "rect(0, 0, 0, 0)",
  whiteSpace: "nowrap",
  border: 0,
};

function joinClasses(...parts: Array<string | undefined | false | null>): string | undefined {
  const filtered = parts.filter(Boolean);
  return filtered.length > 0 ? filtered.join(" ") : undefined;
}

function isInteractiveTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(target.closest('button, a, select, input, textarea, [role="button"]'));
}

export interface DataTableVirtualizedProps<T> {
  columns: readonly DataTableColumn<T>[];
  rows: readonly T[];
  getRowKey: (row: T, rowIndex: number) => string | number;
  getRowId?: (row: T, rowIndex: number) => string | undefined;
  getRowClassName?: (row: T, rowIndex: number) => string | undefined;
  caption: React.ReactNode;
  captionVisibility: "sr-only" | "visible";
  captionId: string;
  stickyHeader?: boolean;
  sort?: DataTableSortState | null;
  onSortChange?: (columnId: string) => void;
  onRowClick?: (row: T, rowIndex: number, event: MouseEvent<HTMLElement>) => void;
  classNames?: DataTableClassNames;
  regionStyle?: CSSProperties;
  tableStyle?: CSSProperties;
  id?: string;
  options: DataTableVirtualizationOptions;
}

export default function DataTableVirtualized<T>({
  columns,
  rows,
  getRowKey,
  getRowId,
  getRowClassName,
  caption,
  captionVisibility,
  captionId,
  stickyHeader = true,
  sort = null,
  onSortChange,
  onRowClick,
  classNames,
  regionStyle,
  tableStyle,
  id,
  options,
}: DataTableVirtualizedProps<T>) {
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const estimateSize = options.estimateSize ?? 56;
  const overscan = options.overscan ?? 6;
  const maxHeight = options.maxHeight ?? 480;
  const numericHeight = typeof maxHeight === "number" ? maxHeight : 480;

  // eslint-disable-next-line react-hooks/incompatible-library
  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollContainerRef.current,
    estimateSize: () => estimateSize,
    overscan,
    initialRect: { width: 800, height: numericHeight },
  });

  const gridTemplateColumns =
    options.gridTemplateColumns ?? `repeat(${columns.length}, minmax(0, 1fr))`;

  const virtualItems = rowVirtualizer.getVirtualItems();

  return (
    <div
      ref={scrollContainerRef}
      id={id}
      role="region"
      aria-labelledby={captionId}
      tabIndex={0}
      className={classNames?.region}
      style={{
        overflow: "auto",
        maxHeight,
        ...regionStyle,
      }}
    >
      <div
        role="table"
        aria-labelledby={captionId}
        aria-rowcount={rows.length + 1}
        aria-colcount={columns.length}
        className={classNames?.table}
        style={tableStyle}
      >
        <div
          id={captionId}
          className={classNames?.caption}
          style={captionVisibility === "sr-only" ? SR_ONLY_STYLE : undefined}
        >
          {caption}
        </div>

        <div
          role="rowgroup"
          className={classNames?.thead}
          style={
            stickyHeader
              ? {
                  position: "sticky",
                  top: 0,
                  zIndex: 5,
                }
              : undefined
          }
        >
          <div
            role="row"
            aria-rowindex={1}
            className={classNames?.headerRow}
            style={{
              display: "grid",
              gridTemplateColumns,
            }}
          >
            {columns.map((col, colIndex) => {
              const isSortable = Boolean(col.sortable && onSortChange);
              const activeDirection =
                isSortable && sort && sort.columnId === col.id ? sort.direction : null;
              const ariaSort: "ascending" | "descending" | "none" | undefined = isSortable
                ? activeDirection === "asc"
                  ? "ascending"
                  : activeDirection === "desc"
                    ? "descending"
                    : "none"
                : undefined;
              return (
                <div
                  key={col.id}
                  role="columnheader"
                  aria-colindex={colIndex + 1}
                  aria-sort={ariaSort}
                  className={joinClasses(classNames?.th, col.headerClassName)}
                  style={col.align ? { textAlign: col.align } : undefined}
                >
                  {isSortable ? (
                    <button
                      type="button"
                      onClick={() => onSortChange?.(col.id)}
                      className={classNames?.sortButton}
                      style={
                        classNames?.sortButton
                          ? undefined
                          : {
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "2px",
                              background: "transparent",
                              border: 0,
                              padding: 0,
                              margin: 0,
                              font: "inherit",
                              letterSpacing: "inherit",
                              textTransform: "inherit",
                              color: "inherit",
                              cursor: "pointer",
                            }
                      }
                    >
                      <span>{col.header}</span>
                      <SortDirectionIndicator
                        direction={activeDirection}
                        className={classNames?.sortIndicator}
                      />
                    </button>
                  ) : (
                    col.header
                  )}
                </div>
              );
            })}
          </div>
        </div>

        <div
          role="rowgroup"
          className={classNames?.tbody}
          style={{
            position: "relative",
            height: `${rowVirtualizer.getTotalSize()}px`,
          }}
        >
          {virtualItems.map((virtualRow) => {
            const row = rows[virtualRow.index];
            const rowIndex = virtualRow.index;
            return (
              <div
                key={getRowKey(row, rowIndex)}
                id={getRowId ? getRowId(row, rowIndex) : undefined}
                role="row"
                aria-rowindex={rowIndex + 2}
                className={joinClasses(
                  classNames?.row,
                  getRowClassName ? getRowClassName(row, rowIndex) : undefined,
                )}
                style={{
                  position: "absolute",
                  top: 0,
                  left: 0,
                  width: "100%",
                  transform: `translateY(${virtualRow.start}px)`,
                  display: "grid",
                  gridTemplateColumns,
                }}
                onClick={
                  onRowClick
                    ? (event) => {
                        if (isInteractiveTarget(event.target)) return;
                        onRowClick(row, rowIndex, event);
                      }
                    : undefined
                }
              >
                {columns.map((col, colIndex) => {
                  const dynamicCellClass =
                    typeof col.cellClassName === "function"
                      ? col.cellClassName(row, rowIndex)
                      : col.cellClassName;
                  const cellClass = joinClasses(
                    classNames?.cell,
                    col.isRowHeader ? classNames?.rowHeader : undefined,
                    col.className,
                    dynamicCellClass,
                  );
                  const title = col.cellTitle ? col.cellTitle(row, rowIndex) : undefined;
                  return (
                    <div
                      key={col.id}
                      role={col.isRowHeader ? "rowheader" : "cell"}
                      aria-colindex={colIndex + 1}
                      className={cellClass}
                      title={title}
                      data-label={col.dataLabel}
                      style={col.align ? { textAlign: col.align } : undefined}
                      onClick={
                        col.onCellClick
                          ? (event) => col.onCellClick?.(event, row, rowIndex)
                          : undefined
                      }
                    >
                      {col.renderCell(row, rowIndex)}
                    </div>
                  );
                })}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
