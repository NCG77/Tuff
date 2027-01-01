import { useId, type CSSProperties, type MouseEvent, type ReactNode } from "react";
import DataTableVirtualized from "./DataTableVirtualized";

export type DataTableSortDirection = "asc" | "desc";

export interface DataTableSortState {
  columnId: string;
  direction: DataTableSortDirection;
}

export interface DataTableColumn<T> {
  id: string;
  header: ReactNode;
  renderCell: (row: T, rowIndex: number) => ReactNode;
  sortable?: boolean;
  isRowHeader?: boolean;
  align?: "left" | "center" | "right";
  className?: string;
  headerClassName?: string;
  cellClassName?: string | ((row: T, rowIndex: number) => string | undefined);
  cellTitle?: (row: T, rowIndex: number) => string | undefined;
  dataLabel?: string;
  onCellClick?: (
    event: MouseEvent<HTMLTableCellElement | HTMLDivElement>,
    row: T,
    rowIndex: number,
  ) => void;
}

export interface DataTableClassNames {
  region?: string;
  table?: string;
  caption?: string;
  thead?: string;
  headerRow?: string;
  th?: string;
  sortButton?: string;
  sortIndicator?: string;
  tbody?: string;
  row?: string;
  cell?: string;
  rowHeader?: string;
  empty?: string;
}

export interface DataTableVirtualizationOptions {
  estimateSize?: number;
  overscan?: number;
  maxHeight?: number | string;
  gridTemplateColumns?: string;
}

export interface DataTableProps<T> {
  columns: readonly DataTableColumn<T>[];
  rows: readonly T[];
  getRowKey: (row: T, rowIndex: number) => string | number;
  getRowId?: (row: T, rowIndex: number) => string | undefined;
  getRowClassName?: (row: T, rowIndex: number) => string | undefined;
  caption: ReactNode;
  captionVisibility?: "sr-only" | "visible";
  captionId?: string;
  emptyState?: ReactNode;
  stickyHeader?: boolean;
  scrollRegion?: boolean;
  responsiveMode?: "scroll" | "stacked";
  virtualized?: boolean | DataTableVirtualizationOptions;
  sort?: DataTableSortState | null;
  onSortChange?: (columnId: string) => void;
  onRowClick?: (row: T, rowIndex: number, event: MouseEvent<HTMLElement>) => void;
  classNames?: DataTableClassNames;
  regionStyle?: CSSProperties;
  tableStyle?: CSSProperties;
  id?: string;
}

export function SortDirectionIndicator({
  direction,
  className,
}: {
  direction: DataTableSortDirection | null;
  className?: string;
}) {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width="12"
      height="12"
      viewBox="0 0 12 12"
      fill="none"
      className={className}
      style={{
        display: "inline-block",
        verticalAlign: "middle",
        marginLeft: "4px",
        flexShrink: 0,
      }}
    >
      <path
        d="M6 1.75L9.25 5H2.75L6 1.75Z"
        fill="currentColor"
        opacity={direction === "asc" ? 1 : 0.3}
      />
      <path
        d="M6 10.25L2.75 7H9.25L6 10.25Z"
        fill="currentColor"
        opacity={direction === "desc" ? 1 : 0.3}
      />
    </svg>
  );
}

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

export default function DataTable<T>({
  columns,
  rows,
  getRowKey,
  getRowId,
  getRowClassName,
  caption,
  captionVisibility = "sr-only",
  captionId,
  emptyState,
  stickyHeader = false,
  scrollRegion = true,
  responsiveMode = "scroll",
  virtualized = false,
  sort = null,
  onSortChange,
  onRowClick,
  classNames,
  regionStyle,
  tableStyle,
  id,
}: DataTableProps<T>) {
  const generatedId = useId();
  const resolvedCaptionId = captionId ?? `${generatedId}-caption`;

  if (rows.length === 0) {
    if (emptyState !== undefined) {
      return classNames?.empty ? (
        <div id={id} className={classNames.empty}>
          {emptyState}
        </div>
      ) : (
        <>{emptyState}</>
      );
    }
    return null;
  }

  if (virtualized) {
    const options: DataTableVirtualizationOptions =
      typeof virtualized === "boolean" ? {} : virtualized;
    return (
      <DataTableVirtualized
        columns={columns}
        rows={rows}
        getRowKey={getRowKey}
        getRowId={getRowId}
        getRowClassName={getRowClassName}
        caption={caption}
        captionVisibility={captionVisibility}
        captionId={resolvedCaptionId}
        stickyHeader={stickyHeader}
        sort={sort}
        onSortChange={onSortChange}
        onRowClick={onRowClick}
        classNames={classNames}
        regionStyle={regionStyle}
        tableStyle={tableStyle}
        id={id}
        options={options}
      />
    );
  }

  // Explicit ARIA table roles preserve Safari/WebKit VoiceOver semantics when
  // stacked mobile layouts override CSS display properties on table elements.
  const useExplicitRoles = responsiveMode === "stacked";

  const tableElement = (
    <table
      id={!scrollRegion ? id : undefined}
      role={useExplicitRoles ? "table" : undefined}
      className={classNames?.table}
      style={tableStyle}
    >
      <caption
        id={resolvedCaptionId}
        className={classNames?.caption}
        style={captionVisibility === "sr-only" ? SR_ONLY_STYLE : undefined}
      >
        {caption}
      </caption>
      <thead role={useExplicitRoles ? "rowgroup" : undefined} className={classNames?.thead}>
        <tr role={useExplicitRoles ? "row" : undefined} className={classNames?.headerRow}>
          {columns.map((col) => {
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
            const thStyle: CSSProperties | undefined =
              stickyHeader || col.align
                ? {
                    ...(stickyHeader ? { position: "sticky", top: 0, zIndex: 5 } : undefined),
                    ...(col.align ? { textAlign: col.align } : undefined),
                  }
                : undefined;
            return (
              <th
                key={col.id}
                scope="col"
                role={useExplicitRoles ? "columnheader" : undefined}
                aria-sort={ariaSort}
                className={joinClasses(classNames?.th, col.headerClassName)}
                style={thStyle}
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
              </th>
            );
          })}
        </tr>
      </thead>
      <tbody role={useExplicitRoles ? "rowgroup" : undefined} className={classNames?.tbody}>
        {rows.map((row, rowIndex) => (
          <tr
            key={getRowKey(row, rowIndex)}
            id={getRowId ? getRowId(row, rowIndex) : undefined}
            role={useExplicitRoles ? "row" : undefined}
            className={joinClasses(
              classNames?.row,
              getRowClassName ? getRowClassName(row, rowIndex) : undefined,
            )}
            onClick={
              onRowClick
                ? (event) => {
                    if (isInteractiveTarget(event.target)) return;
                    onRowClick(row, rowIndex, event);
                  }
                : undefined
            }
          >
            {columns.map((col) => {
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
              const cellStyle = col.align ? { textAlign: col.align } : undefined;
              const handleCellClick = col.onCellClick
                ? (event: MouseEvent<HTMLTableCellElement>) =>
                    col.onCellClick?.(event, row, rowIndex)
                : undefined;

              if (col.isRowHeader) {
                return (
                  <th
                    key={col.id}
                    scope="row"
                    role={useExplicitRoles ? "rowheader" : undefined}
                    className={cellClass}
                    title={title}
                    data-label={col.dataLabel}
                    style={cellStyle}
                    onClick={handleCellClick}
                  >
                    {col.renderCell(row, rowIndex)}
                  </th>
                );
              }

              return (
                <td
                  key={col.id}
                  role={useExplicitRoles ? "cell" : undefined}
                  className={cellClass}
                  title={title}
                  data-label={col.dataLabel}
                  style={cellStyle}
                  onClick={handleCellClick}
                >
                  {col.renderCell(row, rowIndex)}
                </td>
              );
            })}
          </tr>
        ))}
      </tbody>
    </table>
  );

  if (!scrollRegion) {
    return tableElement;
  }

  return (
    <div
      id={id}
      role="region"
      aria-labelledby={resolvedCaptionId}
      tabIndex={0}
      className={classNames?.region}
      style={{
        overflowX: "auto",
        ...regionStyle,
      }}
    >
      {tableElement}
    </div>
  );
}
