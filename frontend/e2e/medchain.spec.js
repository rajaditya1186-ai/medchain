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

});
