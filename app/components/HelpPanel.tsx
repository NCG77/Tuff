import React from 'react';
import { BookOpen, Key, Shield, Zap, Info, ArrowRight } from 'lucide-react';
import styles from '@/app/src/main_page/page.module.css';

export default function HelpPanel({ onUpgradeClick }: { onUpgradeClick: () => void }) {
  return (
    <div className={styles.helpContainer}>
      <div className={styles.helpInner}>
        <div className={styles.helpHero}>
          <h2 className={styles.helpHeroTitle}>
            TUFF Support & Documentation
          </h2>
          <p className={styles.helpHeroSubtitle}>
            Everything you need to secure and optimize your cloud infrastructure.
          </p>
        </div>

        <section className={styles.helpSection}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <Key size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>Setting up the AWS Agent</h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Tuff needs AWS credentials to read your resource configuration and CloudWatch metrics.
              Use a dedicated IAM user, never your root account.
            </p>
            <ol>
              <li>
                <strong>Create an IAM user:</strong> In the AWS Console, go to IAM and create a
                user named <code>tuff-agent</code>.
              </li>
              <li>
                <strong>Attach a policy:</strong> Click <em>Copy IAM Policy JSON</em> on the
                Connect AWS Account panel, then in AWS IAM open your user → Add permissions →
                Create inline policy → JSON tab → paste → Next → Create. The policy has a read-only
                block for scanning and a remediation block used only when you approve an action. For
                read-only Tuff, keep only <code>TUFFReadOnlyAccess</code> before creating it.
              </li>
              <li>
                <strong>Generate keys:</strong> Create an access key for this user (choose
                &quot;Application running outside AWS&quot;).
              </li>
              <li>
                <strong>Connect:</strong> Click &quot;Connect AWS Account&quot; in the sidebar,
                paste the keys, and pick a region.
              </li>
            </ol>
            <div className={styles.helpNote}>
              <Info size={20} style={{ flexShrink: 0, marginTop: '2px' }} />
              <p style={{ margin: 0, fontSize: '14px' }}>
                <strong>How your keys are handled:</strong> they are encrypted and kept only in this
                browser tab, then discarded when you sign out or close the tab. They are sent to the
                Tuff API to run each scan or approved action and are never written to our database.
                Rotate them in AWS if you ever suspect exposure.
              </p>
            </div>
          </div>
        </section>

        <section className={styles.helpSection}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <Zap size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>Real-Time EventBridge Sync</h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Tuff can prune findings automatically when you delete a resource directly in the AWS
              console. This is optional and needs a little setup:
            </p>
            <ol>
              <li>
                <strong>IAM permissions:</strong> The downloadable policy already includes the
                EventBridge and SNS permissions needed to create the rule.
              </li>
              <li>
                <strong>Create an EventBridge rule:</strong> In Amazon EventBridge, create a rule
                matching <em>AWS API Call via CloudTrail</em> for deletion events such as{' '}
                <code>TerminateInstances</code>, <code>DeleteVolume</code>,{' '}
                <code>DeleteDBInstance</code>, <code>DeleteBucket</code> and{' '}
                <code>DeleteVpc</code>.
              </li>
              <li>
                <strong>Point it at Tuff:</strong> Use an API Destination (or an SNS topic with an
                HTTPS subscription) targeting{' '}
                <code>/api/webhooks/aws?user_id=&lt;your Tuff user id&gt;</code>.
              </li>
              <li>
                <strong>Add the shared secret:</strong> The endpoint only accepts deliveries
                carrying the <code>X-Tuff-Webhook-Secret</code> header, which your operator
                configures as <code>AWS_WEBHOOK_SECRET</code>. Add it as a static header on the API
                Destination connection. Without it the webhook is rejected, because anything that
                can post here can modify your scan history.
              </li>
            </ol>
          </div>
        </section>

        <section className={styles.helpSection}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <BookOpen size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>Application Manual</h3>
          </div>

          <div className={styles.helpManualGrid}>
            <div className={styles.helpCard}>
              <h4 className={styles.helpCardTitle}>Cloud Overview</h4>
              <p className={styles.helpCardText}>
                View all your scanned resources, identified security vulnerabilities, and
                AI-generated remediation steps. Click on any finding to view an in-depth analysis
                from our AI engine.
              </p>
            </div>

            <div className={styles.helpCard}>
              <h4 className={styles.helpCardTitle}>Cost Explorer</h4>
              <p className={styles.helpCardText}>
                Discover unused resources and over-provisioned instances. Tuff estimates the
                potential monthly saving for each one and can apply the fix once you approve it.
              </p>
            </div>

            <div className={styles.helpCard}>
              <h4 className={styles.helpCardTitle}>Alerts & Logs</h4>
              <p className={styles.helpCardText}>
                Set up custom billing or CPU threshold alerts. The Logs tab acts as your audit
                trail, keeping track of every approval or remediation action you take.
              </p>
            </div>
          </div>
        </section>

        <section className={`${styles.helpSection} ${styles.helpProSection}`}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <Shield size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>TUFF Pro Upgrade Options</h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Free accounts start with 1,000 AI credits. Each finding Tuff analyses costs roughly
              100 credits, so a free account covers about 10 findings. Once the credits run out,
              scanning still works and findings are still listed — they just arrive without the AI
              explanation until you upgrade.
            </p>
            <p>
              <strong>Tuff Pro</strong> is ₹299/month or ₹3,399/year and includes:
            </p>
            <ul>
              <li>
                <strong>10,000 AI credits</strong> added to your balance.
              </li>
              <li>
                <strong>No free-tier cap:</strong> every finding in a scan gets analysed.
              </li>
              <li>
                <strong>Higher rate limits</strong> for scans and remediation.
              </li>
            </ul>
          </div>

          <button
            type="button"
            onClick={onUpgradeClick}
            className={styles.helpProBtn}
          >
            Upgrade to Pro <ArrowRight size={18} />
          </button>
        </section>
      </div>
    </div>
  );
}
