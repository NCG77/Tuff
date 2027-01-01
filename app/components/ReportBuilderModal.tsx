import { useId, useState } from "react";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import FormField from "@/app/components/FormField";
import { useAuth } from "@/app/context/AuthContext";
import {
  api,
  extractFeatureUpgradeContext,
  extractSafeErrorMessageFromBody,
  networkErrorMessage,
  parseErrorDetail,
  type FeatureUpgradeContext,
} from "@/app/lib/config";
import type { TierEntitlements } from "@/app/lib/types";
import AccessibleDialog from "./AccessibleDialog";

type ReportFormat = "html" | "markdown" | "json";

interface ReportBuilderModalProps {
  isOpen: boolean;
  onClose: () => void;
  entitlements?: TierEntitlements | null;
  defaultAccountAlias?: string;
  onUpgradeClick?: (context?: FeatureUpgradeContext) => void;
}

const VALID_HTTPS_LOGO = /^https:\/\/[^\s]+$/i;

export default function ReportBuilderModal({
  isOpen,
  onClose,
  entitlements,
  defaultAccountAlias = "",
  onUpgradeClick,
}: ReportBuilderModalProps) {
  const { user } = useAuth();
  const formErrorId = useId();
  const canExportAudit = Boolean(entitlements?.audit_reports);
  const canWhiteLabel = Boolean(entitlements?.white_label_reports);

  const [brandName, setBrandName] = useState("Tuff FinOps");
  const [logoUrl, setLogoUrl] = useState("");
  const [accountAlias, setAccountAlias] = useState(defaultAccountAlias);
  const [format, setFormat] = useState<ReportFormat>("html");
  const [includeExecutiveSummary, setIncludeExecutiveSummary] = useState(true);
  const [includeDriftDelta, setIncludeDriftDelta] = useState(true);
  const [busyMode, setBusyMode] = useState<"download" | "print" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [invalidField, setInvalidField] = useState<"brandName" | "logoUrl" | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (!isOpen) return null;

  const validateInputs = (): { field: "brandName" | "logoUrl"; message: string } | null => {
    if (canWhiteLabel && logoUrl.trim() && !VALID_HTTPS_LOGO.test(logoUrl.trim())) {
      return { field: "logoUrl", message: "Logo URL must start with https://" };
    }
    if (canWhiteLabel && !brandName.trim()) {
      return { field: "brandName", message: "Brand name is required." };
    }
    return null;
  };

  const buildReportUrl = (overrideFormat?: ReportFormat): string => {
    const params = new URLSearchParams();
    params.set("format", overrideFormat ?? format);
    if (canWhiteLabel) {
      params.set("brand_name", brandName.trim() || "Tuff FinOps");
      if (logoUrl.trim()) {
        params.set("logo_url", logoUrl.trim());
      }
    } else {
      params.set("brand_name", "Tuff FinOps");
    }
    if (accountAlias.trim()) {
      params.set("account_alias", accountAlias.trim());
    }
    params.set("include_executive_summary", String(includeExecutiveSummary));
    params.set("include_drift_delta", String(includeDriftDelta));
    return `${api.endpoints.auditReport}?${params.toString()}`;
  };

  const fetchReport = async (overrideFormat?: ReportFormat): Promise<Response | null> => {
    if (!user) {
      setError("Your session expired. Please sign in again.");
      return null;
    }
    const token = await user.getIdToken();
    const res = await fetch(buildReportUrl(overrideFormat), {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      const body = await res.text();
      const featureCtx = extractFeatureUpgradeContext(res.status, parseErrorDetail(body));
      if (featureCtx && onUpgradeClick) {
        onClose();
        onUpgradeClick(featureCtx);
        return null;
      }
      setError(extractSafeErrorMessageFromBody(res.status, body, "Could not generate audit report."));
      return null;
    }
    return res;
  };

  const handleDownload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canExportAudit) {
      onUpgradeClick?.();
      return;
    }
    const validationErr = validateInputs();
    if (validationErr) {
      setError(validationErr.message);
      setInvalidField(validationErr.field);
      return;
    }

    setBusyMode("download");
    setError(null);
    setInvalidField(null);
    setNotice(null);
    try {
      const res = await fetchReport();
      if (!res) return;

      const content = await res.text();
      const mimeType =
        format === "html"
          ? "text/html;charset=utf-8"
          : format === "markdown"
            ? "text/markdown;charset=utf-8"
            : "application/json;charset=utf-8";
      const ext = format === "markdown" ? "md" : format;
      const slug = (canWhiteLabel ? brandName : "tuff")
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "") || "tuff";

      const blob = new Blob([content], { type: mimeType });
      const blobUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = blobUrl;
      link.download = `${slug}-audit-report-${new Date().toISOString().slice(0, 10)}.${ext}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      setNotice(`Downloaded ${format.toUpperCase()} audit report.`);
    } catch {
      setError(networkErrorMessage());
    } finally {
      setBusyMode(null);
    }
  };

  const handlePrintPdf = async () => {
    if (!canExportAudit) {
      onUpgradeClick?.();
      return;
    }
    const validationErr = validateInputs();
    if (validationErr) {
      setError(validationErr.message);
      setInvalidField(validationErr.field);
      return;
    }

    setBusyMode("print");
    setError(null);
    setInvalidField(null);
    setNotice(null);
    try {
      const res = await fetchReport("html");
      if (!res) return;
      const html = await res.text();
      const blob = new Blob([html], { type: "text/html;charset=utf-8" });
      const blobUrl = URL.createObjectURL(blob);

      const printWindow = window.open(blobUrl, "_blank", "noopener,noreferrer");
      if (printWindow) {
        printWindow.addEventListener(
          "load",
          () => {
            try {
              printWindow.print();
            } catch {
              // Browser may restrict cross-origin/sandbox printing; user can print directly.
            }
          },
          { once: true },
        );
        setNotice("Opened printable report view — choose 'Save as PDF' in the print dialog.");
      } else {
        setError("Popup blocked. Allow popups or download the HTML report and print it locally.");
      }
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
    } catch {
      setError(networkErrorMessage());
    } finally {
      setBusyMode(null);
    }
  };

  return (
    <AccessibleDialog
      isOpen={isOpen}
      onClose={onClose}
      ariaLabelledBy="report-builder-title"
      backdropClassName={styles.confirmOverlay}
      dialogClassName={styles.iamModalDialog}
    >
        <div className={styles.iamModalHeader}>
          <div>
            <h3 id="report-builder-title" className={styles.iamModalTitle}>
              Audit Report Builder
            </h3>
            <p className={styles.iamModalSubtitle}>
              Export your latest cloud waste &amp; security audit in HTML, Markdown, JSON, or
              print-ready PDF.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close report builder"
            className={styles.closeBtn}
          >
            ✕
          </button>
        </div>

        {!canExportAudit && (
          <div className={`${styles.insightBox} ${styles.insightBoxAccent}`} style={{ marginBottom: "1rem" }}>
            <div className={styles.insightLabel}>Startup+ Feature</div>
            <p className={styles.insightText}>
              Audit report exports require a Startup or Agency plan.
            </p>
            {onUpgradeClick && (
              <button
                type="button"
                onClick={() =>
                  onUpgradeClick({
                    feature: "audit_reports",
                    featureLabel: "Audit report exports",
                    requiredTier: "startup",
                    message: "Audit report exports require a Startup or Agency plan.",
                  })
                }
                className={styles.upgradeInlineBtn}
              >
                Upgrade plan
              </button>
            )}
          </div>
        )}

        {canExportAudit && !canWhiteLabel && (
          <div className={styles.insightBox} style={{ marginBottom: "1rem" }}>
            <div className={styles.insightLabel}>White-Label Branding (Agency)</div>
            <p className={styles.insightText}>
              Custom brand names and HTTPS logos are included on the Agency plan. Standard exports
              use Tuff FinOps branding.
            </p>
            {onUpgradeClick && (
              <button
                type="button"
                onClick={() =>
                  onUpgradeClick({
                    feature: "white_label_reports",
                    featureLabel: "White-label branded reports",
                    requiredTier: "agency",
                    message: "White-label branding is included on the Agency plan.",
                  })
                }
                className={styles.upgradeInlineBtn}
              >
                Upgrade to Agency
              </button>
            )}
          </div>
        )}

        {error && (
          <p id={formErrorId} role="alert" className={styles.awsError}>
            {error}
          </p>
        )}
        {notice && (
          <p role="status" className={styles.awsSuccess}>
            ✓ {notice}
          </p>
        )}

        <form onSubmit={handleDownload} className={styles.awsForm}>
          <div className={styles.awsInlineFields}>
            <FormField
              label={
                <>
                  Brand Name {!canWhiteLabel && <span className={styles.statMuted}>(Agency)</span>}
                </>
              }
              className={styles.formGroup}
              invalid={invalidField === "brandName"}
              externalErrorId={invalidField === "brandName" && error ? formErrorId : undefined}
            >
              {(fieldProps) => (
                <input
                  {...fieldProps}
                  type="text"
                  maxLength={100}
                  value={canWhiteLabel ? brandName : "Tuff FinOps"}
                  onChange={(e) => {
                    setBrandName(e.target.value);
                    if (invalidField === "brandName") setInvalidField(null);
                  }}
                  disabled={!canWhiteLabel}
                  placeholder="Acme Cloud Advisory"
                  className={styles.formInput}
                />
              )}
            </FormField>

            <FormField label="Account Alias (optional)" className={styles.formGroup}>
              {(fieldProps) => (
                <input
                  {...fieldProps}
                  type="text"
                  maxLength={100}
                  value={accountAlias}
                  onChange={(e) => setAccountAlias(e.target.value)}
                  placeholder="e.g. prod-aws"
                  className={styles.formInput}
                />
              )}
            </FormField>
          </div>

          <FormField
            label={
              <>
                Logo URL (HTTPS only){" "}
                {!canWhiteLabel && <span className={styles.statMuted}>(Agency)</span>}
              </>
            }
            className={styles.formGroup}
            invalid={invalidField === "logoUrl"}
            externalErrorId={invalidField === "logoUrl" && error ? formErrorId : undefined}
          >
            {(fieldProps) => (
              <input
                {...fieldProps}
                type="url"
                value={canWhiteLabel ? logoUrl : ""}
                onChange={(e) => {
                  setLogoUrl(e.target.value);
                  if (invalidField === "logoUrl") setInvalidField(null);
                }}
                disabled={!canWhiteLabel}
                placeholder="https://example.com/logo.png"
                className={styles.formInput}
              />
            )}
          </FormField>

          <FormField label="Export Format" className={styles.formGroup}>
            {(fieldProps) => (
              <select
                {...fieldProps}
                value={format}
                onChange={(e) => setFormat(e.target.value as ReportFormat)}
                className={styles.formInput}
              >
                <option value="html">Branded HTML Report (.html)</option>
                <option value="markdown">Markdown Summary (.md)</option>
                <option value="json">Structured JSON (.json)</option>
              </select>
            )}
          </FormField>

          <label className={styles.checkboxRow}>
            <input
              type="checkbox"
              checked={includeExecutiveSummary}
              onChange={(e) => setIncludeExecutiveSummary(e.target.checked)}
              className={styles.checkboxInput}
            />
            <span>Include executive summary (cost, savings &amp; severity breakdown)</span>
          </label>

          <label className={styles.checkboxRow}>
            <input
              type="checkbox"
              checked={includeDriftDelta}
              onChange={(e) => setIncludeDriftDelta(e.target.checked)}
              className={styles.checkboxInput}
            />
            <span>Include scan-over-scan drift delta</span>
          </label>

          <div className={styles.confirmActions} style={{ justifyContent: "flex-end", gap: "0.75rem" }}>
            <button
              type="button"
              onClick={handlePrintPdf}
              disabled={!canExportAudit || busyMode !== null}
              className={styles.secondaryActionBtn}
            >
              {busyMode === "print" ? "Preparing…" : "Print / PDF"}
            </button>
            <button
              type="submit"
              disabled={!canExportAudit || busyMode !== null}
              className={styles.awsSubmitBtn}
              style={{ width: "auto", marginTop: 0 }}
            >
              {busyMode === "download" ? "Exporting…" : `Download ${format.toUpperCase()}`}
            </button>
          </div>
        </form>
    </AccessibleDialog>
  );
}
