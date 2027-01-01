"use client";

import { useId } from "react";
import type { CSSProperties, ReactNode } from "react";

export interface FormFieldControlProps {
  id: string;
  "aria-describedby"?: string;
  "aria-invalid"?: true;
}

export interface FormFieldProps {
  label: ReactNode;
  id?: string;
  hint?: ReactNode;
  hintPosition?: "before" | "after";
  error?: ReactNode;
  externalErrorId?: string;
  invalid?: boolean;
  describedBy?: string;
  hideLabel?: boolean;
  className?: string;
  style?: CSSProperties;
  labelClassName?: string;
  hintClassName?: string;
  hintStyle?: CSSProperties;
  errorClassName?: string;
  children: (controlProps: FormFieldControlProps) => ReactNode;
}

export default function FormField({
  label,
  id,
  hint,
  hintPosition = "after",
  error,
  externalErrorId,
  invalid = false,
  describedBy,
  hideLabel = false,
  className,
  style,
  labelClassName,
  hintClassName,
  hintStyle,
  errorClassName,
  children,
}: FormFieldProps) {
  const generatedId = useId();
  const controlId = id ?? generatedId;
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

  const controlProps: FormFieldControlProps = {
    id: controlId,
    ...(describedByIds.length > 0 ? { "aria-describedby": describedByIds.join(" ") } : {}),
    ...(isInvalid ? { "aria-invalid": true as const } : {}),
  };

  const resolvedLabelClassName = hideLabel
    ? labelClassName
      ? `sr-only ${labelClassName}`
      : "sr-only"
    : labelClassName;

  const hintElement = hint ? (
    <p id={hintId} className={hintClassName} style={hintStyle}>
      {hint}
    </p>
  ) : null;

  return (
    <div className={className} style={style}>
      <label htmlFor={controlId} className={resolvedLabelClassName}>
        {label}
      </label>
      {hintPosition === "before" && hintElement}
      {children(controlProps)}
      {hintPosition === "after" && hintElement}
      {hasInlineError && (
        <p id={inlineErrorId} role="alert" className={errorClassName}>
          {error}
        </p>
      )}
    </div>
  );
}
