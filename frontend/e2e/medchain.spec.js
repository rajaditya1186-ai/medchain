import { test, expect } from '@playwright/test';

test.describe('MedChain Full Clinical E2E Suite', () => {

  test('P10-T03: Patient Web Crypto upload, IndexedDB vault, Share QR, Vault Backup, and Inspector', async ({ page }) => {
    const consoleErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (!text.includes('favicon.ico') && !text.includes('401 (Unauthorized)') && !text.startsWith('Warning:')) {
          consoleErrors.push(text);
        }
      }
    });

    const timestamp = Date.now();
    const patientEmail = `patient_browser_${timestamp}@healthchain.org`;
    const patientName = `Eleanor Browser ${timestamp}`;
    const patientPass = 'PatientSecure#2026';

    await page.goto('/');

    await page.click('button:has-text("Create MedChain Account")');
    await expect(page.locator('h2:has-text("Create Account")')).toBeVisible();

    await page.fill('#reg-name', patientName);
    await page.fill('#reg-email', patientEmail);
    await page.fill('#reg-password', patientPass);

    await page.click('button[type="submit"]:has-text("Create Account & Sign In")');

    await expect(page.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('text=Upload & Client-Side Encrypt Health Record')).toBeVisible();

    const samplePdfBuffer = Buffer.from(
      '%PDF-1.4\n1 0 obj\n<< /Title (E2E Automated Clinical Report)\n' +
      '/Patient (Eleanor Browser)\n' +
      '/Vitals (BP: 120/80 mmHg, HR: 72 bpm, Glucose: 95 mg/dL) >>\n' +
      'endobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF'
    );

    const fileInput = page.locator('input[type="file"]');
    await fileInput.setInputFiles({
      name: 'cardiology_browser_report.pdf',
      mimeType: 'application/pdf',
      buffer: samplePdfBuffer
    });

    await expect(page.locator('text=cardiology_browser_report.pdf')).toBeVisible();
    await page.click('button:has-text("Encrypt & Upload")');

    await expect(page.locator('text=cardiology_browser_report.pdf').first()).toBeVisible({ timeout: 20000 });
    await expect(page.locator('text=AES-256-GCM').first()).toBeVisible();

    const vaultKeyCount = await page.evaluate(async () => {
      return new Promise((resolve) => {
        const request = window.indexedDB.open('medchain_vault');
        request.onsuccess = (event) => {
          const db = event.target.result;
          if (!db.objectStoreNames.contains('record_keys')) {
            resolve(0);
            return;
          }
          const tx = db.transaction('record_keys', 'readonly');
          const store = tx.objectStore('record_keys');
          const countReq = store.count();
          countReq.onsuccess = () => resolve(countReq.result);
          countReq.onerror = () => resolve(0);
        };
        request.onerror = () => resolve(0);
      });
    });

    expect(vaultKeyCount).toBeGreaterThanOrEqual(1);

    const shareButton = page.locator('button:has-text("Share QR")').first();
    await shareButton.click();
    await expect(page.locator('#share-modal-title')).toBeVisible();
    await page.click('button:has-text("Copy")');
    await page.click('button:has-text("Close")');

    const backupNoticeBtn = page.locator('button:has-text("Export Vault Backup")').first();
    if (await backupNoticeBtn.isVisible()) {
      await backupNoticeBtn.click();
    } else {
      await page.click('button:has-text("Key Vault & Backup")');
      await page.click('button:has-text("Export Encrypted Backup")');
    }

    await expect(page.locator('#vault-modal-title')).toBeVisible();
    await page.fill('input[placeholder="Enter strong backup passphrase"]', 'VaultSecret#2026');
    await page.fill('input[placeholder="Repeat passphrase"]', 'VaultSecret#2026');

    await page.click('button:has-text("Export .medchain-vault.json")');
    await expect(page.locator('text=Exported vault backup')).toBeVisible({ timeout: 10000 });

    await page.click('button:has-text("Restore Vault")');
    await expect(page.locator('button:has-text("Restore Keys to Browser")')).toBeVisible();
    await page.click('button[aria-label="Close dialog"]');

    const inspectButton = page.locator('button:has-text("Inspect")').first();
    await inspectButton.click();
    await expect(page.locator('button:has-text("Overview & Decrypt")')).toBeVisible({ timeout: 10000 });
    await page.click('button[aria-label="Close inspector"]');

    expect(consoleErrors).toEqual([]);
  });

  test('P10-T03: Clinician session, RSA-OAEP key generation, and Break-Glass ZKP modal', async ({ browser }) => {
    const context = await browser.newContext();
    const page = await context.newPage();

    const consoleErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (!text.includes('favicon.ico') && !text.includes('401 (Unauthorized)') && !text.startsWith('Warning:')) {
          consoleErrors.push(text);
        }
      }
    });

    const timestamp = Date.now();
    const docEmail = `doctor_browser_${timestamp}@hospital.org`;
    const docName = `Dr. Marcus Vance ${timestamp}`;
    const docPass = 'DoctorSecure#2026';

    await page.goto('/');

    await page.click('button:has-text("Create MedChain Account")');
    await page.click('.role-select-card:has-text("Doctor")');

    await page.fill('#reg-name', docName);
    await page.fill('#reg-email', docEmail);
    await page.fill('#reg-password', docPass);

    await page.click('button[type="submit"]:has-text("Create Account & Sign In")');

    await expect(page.locator('h1:has-text("Clinician Workspace")')).toBeVisible({ timeout: 15000 });

    await page.click('button:has-text("RSA Key Management")');
    const genBtn = page.locator('button:has-text("Generate & Register RSA Key")');
    if (await genBtn.isVisible()) {
      await genBtn.click();
      await expect(page.locator('text=RSA-OAEP-2048 keypair generated')).toBeVisible({ timeout: 15000 });
    }

    const breakGlassBtn = page.locator('button:has-text("Break-Glass")').first();
    await expect(breakGlassBtn).toBeVisible();
    await breakGlassBtn.click();

    await expect(page.locator('h2:has-text("Emergency Break-Glass Access")')).toBeVisible();
    await expect(page.locator('text=Active Merkle Root (Poseidon Depth-8)')).toBeVisible({ timeout: 10000 });
    await expect(page.locator('button[aria-label="Close emergency dialog"]')).toBeVisible();

    await page.click('button[aria-label="Close emergency dialog"]');
    await expect(page.locator('h2:has-text("Emergency Break-Glass Access")')).not.toBeVisible();

    expect(consoleErrors).toEqual([]);
    await context.close();
  });

  test('P10-T05: Patient and Doctor Profile View and Edit workflow', async ({ browser }) => {
    const patientContext = await browser.newContext();
    const patientPage = await patientContext.newPage();

    const timestamp = Date.now();
    const patientEmail = `patient_prof_${timestamp}@medchain.org`;
    const patientName = `Clara Profile ${timestamp}`;
    const patientPass = 'PatientSecure#2026';

    await patientPage.goto('/');

    await patientPage.click('button:has-text("Create MedChain Account")');
    await patientPage.fill('#reg-name', patientName);
    await patientPage.fill('#reg-email', patientEmail);
    await patientPage.fill('#reg-password', patientPass);
    await patientPage.click('button[type="submit"]:has-text("Create Account & Sign In")');

    await expect(patientPage.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });

    await patientPage.click('button:has-text("User Profile")');
    await expect(patientPage.locator('h1')).toContainText(patientName, { timeout: 10000 });
    await expect(patientPage.locator('.card-title:has-text("Personal Details")')).toBeVisible();
    await expect(patientPage.locator('.card-title:has-text("Medical & Emergency Info")')).toBeVisible();
    await expect(patientPage.locator('button:has-text("Edit Profile")')).toBeVisible({ timeout: 10000 });

    await patientPage.click('button:has-text("Edit Profile")');
    await patientPage.fill('#input-phone', '+1-555-0199');
    await patientPage.selectOption('#input-bloodgroup', 'O+');
    await patientPage.fill('#input-allergies', 'Penicillin, Latex');
    await patientPage.fill('#input-emergency-name', 'Thomas Profile');
    await patientPage.fill('#input-emergency-phone', '+1-555-0198');

    await patientPage.click('button:has-text("Save Changes")');
    await expect(patientPage.locator('text=Profile updated successfully')).toBeVisible({ timeout: 10000 });
    await expect(patientPage.locator('text=O+')).toBeVisible();
    await expect(patientPage.locator('text=Penicillin, Latex')).toBeVisible();

    await patientContext.close();

    const doctorContext = await browser.newContext();
    const doctorPage = await doctorContext.newPage();

    const docEmail = `doctor_prof_${timestamp}@medchain.org`;
    const docName = `Dr. Nathan Profile ${timestamp}`;
    const docPass = 'DoctorSecure#2026';

    await doctorPage.goto('/');

    await doctorPage.click('button:has-text("Create MedChain Account")');
    await doctorPage.click('.role-select-card:has-text("Doctor")');
    await doctorPage.fill('#reg-name', docName);
    await doctorPage.fill('#reg-email', docEmail);
    await doctorPage.fill('#reg-password', docPass);
    await doctorPage.click('button[type="submit"]:has-text("Create Account & Sign In")');

    await expect(doctorPage.locator('h1:has-text("Clinician Workspace")')).toBeVisible({ timeout: 15000 });

    await doctorPage.click('button:has-text("Doctor Profile")');
    await expect(doctorPage.locator('h1')).toContainText(docName, { timeout: 10000 });
    await expect(doctorPage.locator('.card-title:has-text("Clinical & Professional Credentials")')).toBeVisible();
    await expect(doctorPage.locator('button:has-text("Edit Profile")')).toBeVisible({ timeout: 10000 });

    await doctorPage.click('button:has-text("Edit Profile")');
    await doctorPage.fill('#input-spec', 'Interventional Pulmonology');
    await doctorPage.fill('#input-license', 'LIC-MED-7719');
    await doctorPage.fill('#input-hosp', 'St. Jude Academic Medical Center');
    await doctorPage.fill('#input-yoe', '15');
    await doctorPage.fill('#input-bio', 'Pulmonologist specializing in advanced bronchoscopy and pleural disease.');

    await doctorPage.click('button:has-text("Save Changes")');
    await expect(doctorPage.locator('text=Profile updated successfully')).toBeVisible({ timeout: 10000 });
    await expect(doctorPage.locator('text=Interventional Pulmonology')).toBeVisible();
    await expect(doctorPage.locator('text=St. Jude Academic Medical Center')).toBeVisible();
    await expect(doctorPage.locator('text=15 years')).toBeVisible();

    await doctorContext.close();
  });

  test('P10-T06: Unauthenticated main landmark, lazy snarkjs, and ConfirmModal workflows', async ({ page }) => {
    const consoleErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (!text.includes('favicon.ico') && !text.includes('401 (Unauthorized)') && !text.startsWith('Warning:')) {
          consoleErrors.push(text);
        }
      }
    });

    await page.goto('/');
    await expect(page.locator('main')).toBeVisible();

    const seoDesc = await page.locator('meta[name="description"]').getAttribute('content');
    expect(seoDesc && seoDesc.length).toBeGreaterThan(20);

    const lazySnarkState = await page.evaluate(() => ({
      hasWindowSnarkjs: typeof window.snarkjs !== 'undefined',
      hasScriptTag: Boolean(document.querySelector('script[src*="snarkjs"]'))
    }));
    expect(lazySnarkState.hasWindowSnarkjs).toBe(false);
    expect(lazySnarkState.hasScriptTag).toBe(false);

    const timestamp = Date.now();
    await page.click('button:has-text("Create MedChain Account")');
    await page.fill('#reg-name', `Confirm Tester ${timestamp}`);
    await page.fill('#reg-email', `confirm_${timestamp}@medchain.org`);
    await page.fill('#reg-password', 'PatientSecure#2026');
    await page.click('button[type="submit"]:has-text("Create Account & Sign In")');

    await expect(page.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });

    const samplePdfBuffer = Buffer.from(
      '%PDF-1.4\n1 0 obj\n<< /Title (ConfirmModal Delete Test) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF'
    );
    await page.locator('input[type="file"]').setInputFiles({
      name: 'confirm_delete_test.pdf',
      mimeType: 'application/pdf',
      buffer: samplePdfBuffer
    });
    await page.click('button:has-text("Encrypt & Upload")');
    await expect(page.locator('text=confirm_delete_test.pdf').first()).toBeVisible({ timeout: 20000 });

    await page.locator('button:has-text("Delete")').first().click();
    await expect(page.locator('#confirm-modal-heading:has-text("Delete Health Record")')).toBeVisible();
    await page.click('button:has-text("Delete Record")');
    await expect(page.locator('text=Record removed from archive.')).toBeVisible({ timeout: 10000 });

    await page.click('button:has-text("User Profile")');
    await page.click('button:has-text("Edit Profile")');
    await page.fill('#input-phone', '+1-555-9999');
    await page.click('button:has-text("Cancel")');
    await expect(page.locator('#confirm-modal-heading:has-text("Discard Profile Changes")')).toBeVisible();
    await page.click('button:has-text("Discard Changes")');
    await expect(page.locator('button:has-text("Edit Profile")')).toBeVisible();

    expect(consoleErrors).toEqual([]);
  });

  test('P10-T07: Key Vault status is isolated per account and renders 0 Keys for new accounts', async ({ page }) => {
    const consoleErrors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (!text.includes('favicon.ico') && !text.includes('401 (Unauthorized)') && !text.startsWith('Warning:')) {
          consoleErrors.push(text);
        }
      }
    });

    await page.goto('/');
    await page.evaluate(async () => {
      await new Promise((resolve, reject) => {
        const req = window.indexedDB.open('medchain_vault', 2);
        req.onupgradeneeded = (event) => {
          const db = event.target.result;
          if (!db.objectStoreNames.contains('record_keys')) {
            db.createObjectStore('record_keys', { keyPath: 'record_id' });
          }
          if (!db.objectStoreNames.contains('doctor_rsa_keys')) {
            db.createObjectStore('doctor_rsa_keys', { keyPath: 'id' });
          }
        };
        req.onsuccess = (event) => {
          const db = event.target.result;
          const tx = db.transaction('record_keys', 'readwrite');
          const store = tx.objectStore('record_keys');
          store.put({ record_id: 'legacy-orphan-1', key_b64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', created_at: new Date().toISOString() });
          store.put({ record_id: 'legacy-orphan-2', key_b64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', created_at: new Date().toISOString() });
          store.put({ record_id: 'other-user-key-3', owner_id: 'different-user-uuid', key_b64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', created_at: new Date().toISOString() });
          tx.oncomplete = () => resolve(true);
          tx.onerror = () => reject(tx.error);
        };
        req.onerror = () => reject(req.error);
      });
    });

    const ts1 = Date.now();
    await page.click('button:has-text("Create MedChain Account")');
    await page.fill('#reg-name', `Vault Isolation One ${ts1}`);
    await page.fill('#reg-email', `vault_one_${ts1}@medchain.org`);
    await page.fill('#reg-password', 'PatientSecure#2026');
    await page.click('button[type="submit"]:has-text("Create Account & Sign In")');

    await expect(page.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('.bento-card:has-text("Key Vault Status")')).toContainText('0 Keys');
    await expect(page.locator('.records-archive-header')).toContainText('Patient Encrypted Records');
    await expect(page.locator('.records-count-pill')).toContainText('(0)');
    await expect(page.locator('h3:has-text("No health records found")')).toBeVisible();

    const samplePdfBuffer = Buffer.from(
      '%PDF-1.4\n1 0 obj\n<< /Title (Vault Scope Test) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF'
    );
    await page.locator('input[type="file"]').setInputFiles({
      name: 'vault_scope_doc.pdf',
      mimeType: 'application/pdf',
      buffer: samplePdfBuffer
    });
    await page.click('button:has-text("Encrypt & Upload")');
    await expect(page.locator('text=vault_scope_doc.pdf').first()).toBeVisible({ timeout: 20000 });
    await expect(page.locator('.bento-card:has-text("Key Vault Status")')).toContainText('1 Key');

    await page.click('button:has-text("Sign Out")');
    await expect(page.locator('button:has-text("Create MedChain Account")')).toBeVisible({ timeout: 10000 });

    const ts2 = Date.now() + 1;
    await page.click('button:has-text("Create MedChain Account")');
    await page.fill('#reg-name', `Vault Isolation Two ${ts2}`);
    await page.fill('#reg-email', `vault_two_${ts2}@medchain.org`);
    await page.fill('#reg-password', 'PatientSecure#2026');
    await page.click('button[type="submit"]:has-text("Create Account & Sign In")');

    await expect(page.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('.bento-card:has-text("Key Vault Status")')).toContainText('0 Keys');

    expect(consoleErrors).toEqual([]);
  });

  test('P10-T08: Patient sees doctor document access activity and 60-minute limit controls', async ({ browser }) => {
    const timestamp = Date.now();
    const patientContext = await browser.newContext();
    const patientPage = await patientContext.newPage();
    const doctorContext = await browser.newContext();
    const doctorPage = await doctorContext.newPage();

    const patEmail = `pat_activity_${timestamp}@medchain.org`;
    const patName = `Olivia Patient ${timestamp}`;
    const docEmail = `doc_activity_${timestamp}@medchain.org`;
    const docName = `Arthur Pendelton ${timestamp}`;

    await patientPage.goto('/');
    await patientPage.click('button:has-text("Create MedChain Account")');
    await patientPage.fill('#reg-name', patName);
    await patientPage.fill('#reg-email', patEmail);
    await patientPage.fill('#reg-password', 'PatientSecure#2026');
    await patientPage.click('button[type="submit"]:has-text("Create Account & Sign In")');
    await expect(patientPage.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });

    const samplePdfBuffer = Buffer.from(
      '%PDF-1.4\n1 0 obj\n<< /Title (Doctor Access Visibility Report) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF'
    );
    await patientPage.locator('input[type="file"]').setInputFiles({
      name: 'activity_audit_report.pdf',
      mimeType: 'application/pdf',
      buffer: samplePdfBuffer
    });
    await patientPage.click('button:has-text("Encrypt & Upload")');
    await expect(patientPage.locator('text=activity_audit_report.pdf').first()).toBeVisible({ timeout: 20000 });

    await patientPage.locator('button:has-text("Share QR")').first().click();
    const recordId = (await patientPage.locator('#share-record-uuid').innerText()).trim();
    await patientPage.click('button:has-text("Close")');

    await doctorPage.goto('/');
    await doctorPage.click('button:has-text("Create MedChain Account")');
    await doctorPage.click('.role-select-card:has-text("Doctor")');
    await doctorPage.fill('#reg-name', docName);
    await doctorPage.fill('#reg-email', docEmail);
    await doctorPage.fill('#reg-password', 'DoctorSecure#2026');
    await doctorPage.click('button[type="submit"]:has-text("Create Account & Sign In")');
    await expect(doctorPage.locator('h1:has-text("Clinician Workspace")')).toBeVisible({ timeout: 15000 });

    await doctorPage.click('button:has-text("RSA Key Management")');
    await doctorPage.click('button:has-text("Generate & Register RSA Key")');
    await expect(doctorPage.locator('text=RSA-OAEP-2048 keypair generated')).toBeVisible({ timeout: 15000 });

    await doctorPage.click('button:has-text("Access Requests")');
    await doctorPage.fill('#request-rec-id', recordId);
    await doctorPage.fill('#request-reason', 'Cardiology consult');
    await doctorPage.click('button:has-text("Send Access Request")');
    await expect(doctorPage.locator('text=Access request submitted successfully.')).toBeVisible({ timeout: 10000 });

    await patientPage.click('button:has-text("Access & Doctor Activity")');
    await expect(patientPage.locator(`text=Dr. ${docName}`).first()).toBeVisible({ timeout: 10000 });

    const durationSelect = patientPage.locator('select[id^="expiry-"]').first();
    await expect(durationSelect).toHaveValue('60m');
    const optionTexts = await durationSelect.locator('option').allInnerTexts();
    expect(optionTexts.join(' ')).not.toContain('24 Hours');
    expect(optionTexts.join(' ')).toContain('60 Minutes');

    await patientPage.click('button:has-text("Approve Access")');
    await expect(patientPage.locator('text=auto-disables after 60m')).toBeVisible({ timeout: 15000 });

    await doctorPage.click('button:has-text("Authorized Records")');
    await doctorPage.locator('main button:has-text("Refresh")').click();
    await expect(doctorPage.locator('text=activity_audit_report.pdf').first()).toBeVisible({ timeout: 10000 });
    await expect(doctorPage.locator('text=Active Grant ·').first()).toBeVisible();
    await doctorPage.click('button:has-text("Decrypt & Open")');
    await expect(doctorPage.locator('text=Record decrypted locally in memory.')).toBeVisible({ timeout: 15000 });
    await doctorPage.click('button:has-text("Close & Clear Memory")');

    await patientPage.click('button:has-text("Refresh Activity")');
    await expect(patientPage.locator('text=1 access').first()).toBeVisible({ timeout: 10000 });
    await expect(patientPage.locator('text=Decrypted / Downloaded Package').first()).toBeVisible();
    await expect(patientPage.locator(`text=Dr. ${docName}`).nth(1)).toBeVisible();

    await patientPage.locator('main button:has-text("Revoke")').first().click();
    await patientPage.click('button:has-text("Confirm Revocation")');
    await expect(patientPage.locator('text=Access grant revoked immediately.')).toBeVisible({ timeout: 10000 });

    await doctorPage.locator('main button:has-text("Refresh")').click();
    await expect(doctorPage.locator('text=No Authorized Records Yet')).toBeVisible({ timeout: 10000 });

    await patientContext.close();
    await doctorContext.close();
  });

  test('P10-T09: Patient uploads PNG, JPEG, and extension-mismatched authentic PNG/JPEG images while rejecting spoofed files', async ({ page }) => {
    const timestamp = Date.now();
    await page.goto('/');
    await page.click('button:has-text("Create MedChain Account")');
    await page.fill('#reg-name', `Img Patient ${timestamp}`);
    await page.fill('#reg-email', `img_pat_${timestamp}@medchain.org`);
    await page.fill('#reg-password', 'PatientSecure#2026');
    await page.click('button[type="submit"]:has-text("Create Account & Sign In")');
    await expect(page.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });

    const pngBytes = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
      0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54,
      0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
      0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00,
      0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
    ]);

    const jpegBytes = Buffer.from([
      0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
      0x01, 0x01, 0x00, 0x48, 0x00, 0x48, 0x00, 0x00,
      0xff, 0xdb, 0x00, 0x43, 0x00, 0x03, 0x02, 0x02, 0x03, 0x02, 0x02, 0x03,
      0x03, 0x03, 0x03, 0x04, 0x03, 0x03, 0x04, 0x05, 0x08, 0x05, 0x05, 0x04,
      0x04, 0x05, 0x0a, 0x07, 0x07, 0x06, 0x08, 0x0c, 0x0a, 0x0c, 0x0c, 0x0b,
      0x0a, 0x0b, 0x0b, 0x0d, 0x0e, 0x12, 0x10, 0x0d, 0x0e, 0x11, 0x0e, 0x0b,
      0x0b, 0x10, 0x16, 0x10, 0x11, 0x13, 0x14, 0x15, 0x15, 0x15, 0x0c, 0x0f,
      0x17, 0x18, 0x16, 0x14, 0x18, 0x12, 0x14, 0x15, 0x14, 0xff, 0xd9
    ]);

    const fileInput = page.locator('input[type="file"]');

    await fileInput.setInputFiles({
      name: 'xray_panel.png',
      mimeType: 'image/png',
      buffer: pngBytes
    });
    await expect(page.locator('text=xray_panel.png')).toBeVisible();
    await page.click('button:has-text("Encrypt & Upload")');
    await expect(page.locator('text=Record \'xray_panel.png\' encrypted and uploaded.')).toBeVisible({ timeout: 20000 });

    await fileInput.setInputFiles({
      name: 'scan_photo.jpeg',
      mimeType: 'image/jpeg',
      buffer: jpegBytes
    });
    await expect(page.locator('text=scan_photo.jpeg')).toBeVisible();
    await page.click('button:has-text("Encrypt & Upload")');
    await expect(page.locator('text=Record \'scan_photo.jpeg\' encrypted and uploaded.')).toBeVisible({ timeout: 20000 });

    await fileInput.setInputFiles({
      name: 'mislabeled_photo.jpg',
      mimeType: 'image/jpeg',
      buffer: pngBytes
    });
    await expect(page.locator('text=mislabeled_photo.jpg')).toBeVisible();
    await page.click('button:has-text("Encrypt & Upload")');
    await expect(page.locator('text=Record \'mislabeled_photo.jpg\' encrypted and uploaded.')).toBeVisible({ timeout: 20000 });

    await page.selectOption('select[aria-label="Filter record file type"]', 'image');
    await expect(page.locator('text=xray_panel.png').first()).toBeVisible();
    await expect(page.locator('text=scan_photo.jpeg').first()).toBeVisible();
    await expect(page.locator('text=mislabeled_photo.jpg').first()).toBeVisible();

    await fileInput.setInputFiles({
      name: 'fake_exe.png',
      mimeType: 'image/png',
      buffer: Buffer.from('MZ\x90\x00\x03\x00\x00\x00not_a_png')
    });
    await expect(page.locator('text=fake_exe.png')).toBeVisible();
    await page.click('button:has-text("Encrypt & Upload")');
    await expect(page.locator('text=File does not match declared PNG format signature').first()).toBeVisible({ timeout: 10000 });
  });

  test('P10-T10: Doctor scans full authorized patient document set and opened decrypted docs via AI', async ({ browser }) => {
    const timestamp = Date.now();
    const patientContext = await browser.newContext();
    const patientPage = await patientContext.newPage();
    const doctorContext = await browser.newContext();
    const doctorPage = await doctorContext.newPage();

    const patEmail = `pat_fullscan_${timestamp}@medchain.org`;
    const docEmail = `doc_fullscan_${timestamp}@medchain.org`;

    await patientPage.goto('/');
    await patientPage.click('button:has-text("Create MedChain Account")');
    await patientPage.fill('#reg-name', `Clara FullScan ${timestamp}`);
    await patientPage.fill('#reg-email', patEmail);
    await patientPage.fill('#reg-password', 'PatientSecure#2026');
    await patientPage.click('button[type="submit"]:has-text("Create Account & Sign In")');
    await expect(patientPage.locator('h2:has-text("Patient Health Record Portal")')).toBeVisible({ timeout: 15000 });

    const pdfBuf = Buffer.from(
      '%PDF-1.4\n1 0 obj\n<< /Title (Full Record Cardiology) /Patient (Clara) /Vitals (BP: 128/82 mmHg, HR: 76 bpm) >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF'
    );
    await patientPage.locator('input[type="file"]').setInputFiles({
      name: 'cardiology_summary.pdf',
      mimeType: 'application/pdf',
      buffer: pdfBuf
    });
    await patientPage.click('button:has-text("Encrypt & Upload")');
    await expect(patientPage.locator('text=Record \'cardiology_summary.pdf\' encrypted and uploaded.')).toBeVisible({ timeout: 20000 });
    await patientPage.locator('button:has-text("Share QR")').first().click();
    const rec1Id = (await patientPage.locator('#share-record-uuid').innerText()).trim();
    await patientPage.click('button:has-text("Close")');

    const pngBuf = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
      0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54,
      0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
      0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00,
      0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82
    ]);
    await patientPage.locator('input[type="file"]').setInputFiles({
      name: 'chest_xray_scan.png',
      mimeType: 'image/png',
      buffer: pngBuf
    });
    await patientPage.click('button:has-text("Encrypt & Upload")');
    await expect(patientPage.locator('text=Record \'chest_xray_scan.png\' encrypted and uploaded.')).toBeVisible({ timeout: 20000 });
    await patientPage.locator('button:has-text("Share QR")').first().click();
    const rec2Id = (await patientPage.locator('#share-record-uuid').innerText()).trim();
    await patientPage.click('button:has-text("Close")');

    await doctorPage.goto('/');
    await doctorPage.click('button:has-text("Create MedChain Account")');
    await doctorPage.click('.role-select-card:has-text("Doctor")');
    await doctorPage.fill('#reg-name', `Scan Doctor ${timestamp}`);
    await doctorPage.fill('#reg-email', docEmail);
    await doctorPage.fill('#reg-password', 'DoctorSecure#2026');
    await doctorPage.click('button[type="submit"]:has-text("Create Account & Sign In")');
    await expect(doctorPage.locator('h1:has-text("Clinician Workspace")')).toBeVisible({ timeout: 15000 });

    await doctorPage.click('button:has-text("RSA Key Management")');
    await doctorPage.click('button:has-text("Generate & Register RSA Key")');
    await expect(doctorPage.locator('text=Active & Registered')).toBeVisible({ timeout: 15000 });

    await doctorPage.click('button:has-text("Access Requests")');
    await doctorPage.fill('#request-rec-id', rec1Id);
    await doctorPage.click('button:has-text("Send Access Request")');
    await expect(doctorPage.locator(`text=${rec1Id.slice(0, 8)}`).first()).toBeVisible({ timeout: 10000 });

    await doctorPage.fill('#request-rec-id', rec2Id);
    await doctorPage.click('button:has-text("Send Access Request")');
    await expect(doctorPage.locator(`text=${rec2Id.slice(0, 8)}`).first()).toBeVisible({ timeout: 10000 });

    await patientPage.click('button:has-text("Access & Doctor Activity")');
    await expect(patientPage.locator('button:has-text("Approve Access")')).toHaveCount(2, { timeout: 15000 });
    await patientPage.locator('button:has-text("Approve Access")').first().click();
    await expect(patientPage.locator('button:has-text("Approve Access")')).toHaveCount(1, { timeout: 15000 });
    await patientPage.locator('button:has-text("Approve Access")').first().click();
    await expect(patientPage.locator('button:has-text("Approve Access")')).toHaveCount(0, { timeout: 15000 });

    await doctorPage.click('button:has-text("Authorized Records")');
    await doctorPage.locator('main button:has-text("Refresh")').click();
    await expect(doctorPage.locator('button:has-text("Scan All Docs (2)")')).toBeVisible({ timeout: 10000 });

    await doctorPage.locator('button:has-text("Decrypt & Open")').first().click();
    await expect(doctorPage.locator('text=Record decrypted locally in memory.').first()).toBeVisible({ timeout: 15000 });
    await doctorPage.click('button:has-text("Scan with AI")');
    await expect(doctorPage.locator('text=Structured Clinical Summary')).toBeVisible({ timeout: 20000 });
    await expect(doctorPage.locator('[aria-label="Longitudinal Vitals Trend Chart"]')).toBeVisible({ timeout: 15000 });

    await doctorPage.click('button:has-text("Scan All Docs (2)")');
    await expect(doctorPage.locator('text=Full-Record AI Scan (2 Documents)')).toBeVisible({ timeout: 25000 });
    await expect(doctorPage.locator('h3:has-text("cardiology_summary.pdf")')).toBeVisible({ timeout: 15000 });
    await expect(doctorPage.locator('h3:has-text("chest_xray_scan.png")')).toBeVisible({ timeout: 15000 });

    const vitalsChart = doctorPage.locator('[aria-label="Longitudinal Vitals Trend Chart"]');
    await expect(vitalsChart).toBeVisible({ timeout: 15000 });
    await expect(vitalsChart.locator('text=Clinical Normal')).toBeVisible();
    await expect(vitalsChart.locator('text=Single Visit (n = 1)')).toBeVisible();
    await expect(vitalsChart.locator('svg[role="img"]')).toBeVisible();
    const overlappingLabels = await vitalsChart.locator('svg[role="img"] text').evaluateAll((nodes) => {
      const boxes = nodes
        .map((n) => ({ text: (n.textContent || '').trim(), rect: n.getBoundingClientRect() }))
        .filter((item) => item.text && item.rect.width > 0 && item.rect.height > 0);
      const overlaps = [];
      for (let i = 0; i < boxes.length; i++) {
        for (let j = i + 1; j < boxes.length; j++) {
          const a = boxes[i].rect;
          const b = boxes[j].rect;
          const xOverlap = a.left < b.right && a.right > b.left;
          const yOverlap = a.top < b.bottom && a.bottom > b.top;
          if (xOverlap && yOverlap) {
            overlaps.push(`${boxes[i].text} <-> ${boxes[j].text}`);
          }
        }
      }
      return overlaps;
    });
    expect(overlappingLabels).toEqual([]);

    await patientContext.close();
    await doctorContext.close();
  });

});
