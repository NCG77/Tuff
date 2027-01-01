"use client";

import AccessibleDialog from "./AccessibleDialog";
import ResourceScanner, { RESOURCE_TYPES } from "./ResourceScanner";
import styles from "@/app/src/(auth)/main_page/page.module.css";

export interface ResourceScannerDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  scanningResource: string | null;
  useAi?: boolean;
  onToggleUseAi?: (nextUseAi: boolean) => void;
  onScanResourceType: (
    resourceType: string,
    regionOverride?: string,
    useAiOverride?: boolean,
  ) => void;
  error?: string | null;
  onDismissError?: () => void;
}

export default function ResourceScannerDrawer({
  isOpen,
  onClose,
  scanningResource,
  useAi = true,
  onToggleUseAi,
  onScanResourceType,
  error,
  onDismissError,
}: ResourceScannerDrawerProps) {
  const isScanning = scanningResource !== null;
  const activeResourceLabel = scanningResource
    ? RESOURCE_TYPES.find((r) => r.id === scanningResource)?.title ?? scanningResource
    : null;

  const handleRequestClose = () => {
    if (isScanning) return;
    onClose();
  };

  return (
    <AccessibleDialog
      isOpen={isOpen}
      onClose={handleRequestClose}
      ariaLabelledBy="resource-scanner-drawer-title"
      backdropClassName={styles.confirmOverlay}
      backdropStyle={{ justifyContent: "flex-end", padding: 0 }}
      dialogClassName={styles.detailPanel}
      dialogStyle={{
        position: "relative",
        width: "min(720px, 100vw)",
        height: "100vh",
        maxHeight: "100vh",
        overflowY: "auto",
      }}
      closeOnBackdropClick={!isScanning}
      closeOnEscape={!isScanning}
      lockBodyScroll
    >
      <div className={styles.detailHeader}>
        <div>
          <h2 id="resource-scanner-drawer-title" className={styles.detailTitle}>
            Scan AWS Resources
          </h2>
          <p className={styles.detailType}>
            {isScanning
              ? `Scanning ${activeResourceLabel}…`
              : "Run a targeted or full infrastructure scan"}
          </p>
        </div>
        <button
          type="button"
          onClick={handleRequestClose}
          disabled={isScanning}
          aria-label="Close scanner drawer"
          title={isScanning ? "Scan in progress…" : "Close scanner drawer"}
          className={styles.closeBtn}
        >
          ✕
        </button>
      </div>

      <div className={styles.detailContent}>
        {isScanning && (
          <div className={styles.scannerStatusBanner} role="status" aria-live="polite">
            Scanning {activeResourceLabel}… This drawer will close automatically when the scan
            completes.
          </div>
        )}

        {error && (
          <div className={styles.errorBanner} role="alert" style={{ marginBottom: "1rem" }}>
            <div className={styles.errorContent}>
              <span className={styles.errorIcon}>⚠</span>
              <span className={styles.errorMessage}>{error}</span>
            </div>
            {onDismissError && (
              <button
                type="button"
                className={styles.errorClose}
                onClick={onDismissError}
                aria-label="Dismiss error"
              >
                ✕
              </button>
            )}
          </div>
        )}

        <ResourceScanner
          embedded
          scanningResource={scanningResource}
          useAi={useAi}
          onToggleUseAi={onToggleUseAi}
          onScanResourceType={onScanResourceType}
        />
      </div>
    </AccessibleDialog>
  );
}
