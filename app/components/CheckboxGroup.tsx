"use client";

import { useId } from "react";
import type { CSSProperties, ReactNode } from "react";

export interface CheckboxGroupProps {
  legend: ReactNode;
  hint?: ReactNode;
  error?: ReactNode;
  externalErrorId?: string;
  invalid?: boolean;
  describedBy?: string;
  className?: string;
  style?: CSSProperties;
  legendClassName?: string;
  legendStyle?: CSSProperties;
  optionsClassName?: string;
  optionsStyle?: CSSProperties;
  hintClassName?: string;
  errorClassName?: string;
  children: ReactNode;
}

const FIELDSET_RESET_STYLE: CSSProperties = {
  border: 0,
  margin: 0,
  padding: 0,
  minWidth: 0,
};

const LEGEND_RESET_STYLE: CSSProperties = {
  padding: 0,
};

export default function CheckboxGroup({
  legend,
  hint,
  error,
  externalErrorId,
  invalid = false,
  describedBy,
  className,
  style,
  legendClassName,
  legendStyle,
  optionsClassName,
  optionsStyle,
  hintClassName,
  errorClassName,
  children,
}: CheckboxGroupProps) {
  const generatedId = useId();
  const legendId = `${generatedId}-legend`;
  const hintId = `${generatedId}-hint`;
  const inlineErrorId = `${generatedId}-error`;

  const hasInlineError = Boolean(error);
  const isInvalid = hasInlineError || invalid;

  // Order error IDs before hint IDs so screen readers announce the error first.
  const describedByIds: string[] = [];
  if (hasInlineError) describedByIds.push(inlineErrorId);
  if (externalErrorId) describedByIds.push(externalErrorId);
  if (hint) describedByIds.push(hintId);
  if (describedBy) describedByIds.push(describedBy);

  return (
    <fieldset
      className={className}
      style={style ? { ...FIELDSET_RESET_STYLE, ...style } : FIELDSET_RESET_STYLE}
      aria-describedby={describedByIds.length > 0 ? describedByIds.join(" ") : undefined}
      aria-invalid={isInvalid ? true : undefined}
    >
      <legend
        id={legendId}
        className={legendClassName}
        style={legendStyle ? { ...LEGEND_RESET_STYLE, ...legendStyle } : LEGEND_RESET_STYLE}
      >
        {legend}
      </legend>
      {hint && (
        <p id={hintId} className={hintClassName}>
          {hint}
        </p>
      )}
      {optionsClassName || optionsStyle ? (
        <div className={optionsClassName} style={optionsStyle}>
          {children}
        </div>
      ) : (
        children
      )}
      {hasInlineError && (
        <p id={inlineErrorId} role="alert" className={errorClassName}>
          {error}
        </p>
      )}
    </fieldset>
  );
}
