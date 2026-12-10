import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { apiClient } from '../api/client';
import {
  User,
  Mail,
  Calendar,
  Phone,
  Heart,
  Activity,
  Shield,
  KeyRound,
  AlertTriangle,
  Check,
  Copy,
  Edit2,
  X,
  Save,
  RefreshCw,
  FileText,
  Building2,
  Award,
  Lock,
  Stethoscope,
  UserCheck,
  Sparkles,
  Droplet
} from 'lucide-react';
import { AlertBanner, SkeletonTable, ConfirmModal } from '../components/ui';

export default function Profile() {
  const { user: authUser, updateProfileState, logout } = useAuth();
  const { showToast } = useToast();
  const [confirmDiscardOpen, setConfirmDiscardOpen] = useState(false);

  const [profileData, setProfileData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState(null);

  const [isEditing, setIsEditing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState(null);

  const [copiedFingerprint, setCopiedFingerprint] = useState(false);

  const [showPasswordSection, setShowPasswordSection] = useState(false);
  const [passwordForm, setPasswordForm] = useState({
    currentPassword: '',
    newPassword: '',
    confirmPassword: ''
  });
  const [passwordSaving, setPasswordSaving] = useState(false);
  const [passwordError, setPasswordError] = useState(null);

  const [formData, setFormData] = useState({
    name: '',
    phone: '',
    date_of_birth: '',
    gender: '',
    blood_group: '',
    emergency_contact_name: '',
    emergency_contact_phone: '',
    known_allergies: '',
    specialization: '',
    license_number: '',
    hospital_or_clinic: '',
    years_of_experience: '',
    bio: ''
  });

  const fetchProfile = useCallback(async () => {
    setLoading(true);
    setFetchError(null);
    try {
      let data = null;
      try {
        data = await apiClient.get('/users/me');
      } catch (err1) {
        try {
          data = await apiClient.get('/auth/me');
        } catch (err2) {
          if (authUser) {
            data = authUser;
          } else {
            throw err1;
          }
        }
      }
      setProfileData(data);
      setFormData({
        name: data.name || '',
        phone: data.phone || '',
        date_of_birth: data.date_of_birth || data.dob || '',
        gender: data.gender || '',
        blood_group: data.blood_group || '',
        emergency_contact_name: data.emergency_contact_name || '',
        emergency_contact_phone: data.emergency_contact_phone || '',
        known_allergies: data.known_allergies || '',
        specialization: data.specialization || '',
        license_number: data.license_number || '',
        hospital_or_clinic: data.hospital_or_clinic || data.hospital_affiliation || '',
        years_of_experience:
          data.years_of_experience !== null && data.years_of_experience !== undefined ? String(data.years_of_experience) : '',
        bio: data.bio || ''
      });
    } catch (err) {
      if (authUser) {
        setProfileData(authUser);
        setFormData({
          name: authUser.name || '',
          phone: authUser.phone || '',
          date_of_birth: authUser.date_of_birth || authUser.dob || '',
          gender: authUser.gender || '',
          blood_group: authUser.blood_group || '',
          emergency_contact_name: authUser.emergency_contact_name || '',
          emergency_contact_phone: authUser.emergency_contact_phone || '',
          known_allergies: authUser.known_allergies || '',
          specialization: authUser.specialization || '',
          license_number: authUser.license_number || '',
          hospital_or_clinic: authUser.hospital_or_clinic || authUser.hospital_affiliation || '',
          years_of_experience:
            authUser.years_of_experience !== null && authUser.years_of_experience !== undefined
              ? String(authUser.years_of_experience)
              : '',
          bio: authUser.bio || ''
        });
      } else {
        setFetchError(err.message || 'Failed to load user profile.');
        showToast('Could not load profile attributes', 'error');
      }
    } finally {
      setLoading(false);
    }
  }, [authUser, showToast]);

  useEffect(() => {
    fetchProfile();
  }, [fetchProfile]);

  const isDoctor = (profileData?.role || authUser?.role) === 'doctor';

  const isDirty = useMemo(() => {
    if (!profileData) return false;
    if (formData.name !== (profileData.name || '')) return true;
    if (formData.phone !== (profileData.phone || '')) return true;

    if (!isDoctor) {
      if (formData.date_of_birth !== (profileData.date_of_birth || profileData.dob || '')) return true;
      if (formData.gender !== (profileData.gender || '')) return true;
      if (formData.blood_group !== (profileData.blood_group || '')) return true;
      if (formData.emergency_contact_name !== (profileData.emergency_contact_name || '')) return true;
      if (formData.emergency_contact_phone !== (profileData.emergency_contact_phone || '')) return true;
      if (formData.known_allergies !== (profileData.known_allergies || '')) return true;
    } else {
      if (formData.specialization !== (profileData.specialization || '')) return true;
      if (formData.license_number !== (profileData.license_number || '')) return true;
      if (formData.hospital_or_clinic !== (profileData.hospital_or_clinic || profileData.hospital_affiliation || '')) return true;
      const initialYoe =
        profileData.years_of_experience !== null && profileData.years_of_experience !== undefined
          ? String(profileData.years_of_experience)
          : '';
      if (formData.years_of_experience !== initialYoe) return true;
      if (formData.bio !== (profileData.bio || '')) return true;
    }
    return false;
  }, [formData, profileData, isDoctor]);

  useEffect(() => {
    const handleBeforeUnload = (e) => {
      if (isEditing && isDirty) {
        e.preventDefault();
        e.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [isEditing, isDirty]);

  const handleCopyFingerprint = () => {
    const fp = profileData?.public_key_fingerprint;
    if (fp) {
      navigator.clipboard.writeText(fp);
      setCopiedFingerprint(true);
      showToast('Public key fingerprint copied to clipboard', 'success');
      setTimeout(() => setCopiedFingerprint(false), 2000);
    }
  };

  const resetProfileForm = () => {
    if (profileData) {
      setFormData({
        name: profileData.name || '',
        phone: profileData.phone || '',
        date_of_birth: profileData.date_of_birth || profileData.dob || '',
        gender: profileData.gender || '',
        blood_group: profileData.blood_group || '',
        emergency_contact_name: profileData.emergency_contact_name || '',
        emergency_contact_phone: profileData.emergency_contact_phone || '',
        known_allergies: profileData.known_allergies || '',
        specialization: profileData.specialization || '',
        license_number: profileData.license_number || '',
        hospital_or_clinic: profileData.hospital_or_clinic || profileData.hospital_affiliation || '',
        years_of_experience:
          profileData.years_of_experience !== null && profileData.years_of_experience !== undefined
            ? String(profileData.years_of_experience)
            : '',
        bio: profileData.bio || ''
      });
    }
    setSaveError(null);
    setIsEditing(false);
  };

  const handleCancelEdit = () => {
    if (isDirty) {
      setConfirmDiscardOpen(true);
      return;
    }
    resetProfileForm();
  };

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    if (!formData.name.trim()) {
      setSaveError('Full Name is required.');
      return;
    }
    if (formData.name.trim().length < 2) {
      setSaveError('Full Name must be at least 2 characters long.');
      return;
    }

    if (isDoctor && formData.years_of_experience !== '') {
      const yoeNum = Number(formData.years_of_experience);
      if (Number.isNaN(yoeNum) || yoeNum < 0 || yoeNum > 70) {
        setSaveError('Years of Experience must be an integer between 0 and 70.');
        return;
      }
    }

    setSaving(true);
    setSaveError(null);

    // Send empty strings (not null) for cleared fields: the API treats null as
    // "leave unchanged" and "" as "clear this field".
    const payload = {
      name: formData.name.trim(),
      phone: formData.phone.trim()
    };

    if (!isDoctor) {
      payload.date_of_birth = formData.date_of_birth.trim();
      payload.gender = formData.gender.trim();
      payload.blood_group = formData.blood_group.trim();
      payload.emergency_contact_name = formData.emergency_contact_name.trim();
      payload.emergency_contact_phone = formData.emergency_contact_phone.trim();
      payload.known_allergies = formData.known_allergies.trim();
    } else {
      payload.specialization = formData.specialization.trim();
      payload.license_number = formData.license_number.trim();
      payload.hospital_or_clinic = formData.hospital_or_clinic.trim();
      payload.years_of_experience = formData.years_of_experience !== '' ? Number(formData.years_of_experience) : null;
      payload.bio = formData.bio.trim();
    }

    try {
      const updated = await apiClient.put('/users/me', payload);
      setProfileData(updated);
      setIsEditing(false);
      showToast('Profile updated successfully', 'success');
      if (updateProfileState) {
        updateProfileState({ name: updated.name, role: updated.role });
      }
    } catch (err) {
      setSaveError(err.message || 'Failed to update profile.');
      showToast(err.message || 'Profile update failed', 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPasswordError(null);

    if (!passwordForm.currentPassword) {
      setPasswordError('Current password is required.');
      return;
    }
    if (!passwordForm.newPassword) {
      setPasswordError('New password is required.');
      return;
    }
    if (passwordForm.newPassword.length < 8) {
      setPasswordError('New password must be at least 8 characters long.');
      return;
    }
    if (passwordForm.newPassword !== passwordForm.confirmPassword) {
      setPasswordError('New passwords do not match.');
      return;
    }
    if (passwordForm.newPassword === passwordForm.currentPassword) {
      setPasswordError('New password cannot be identical to current password.');
      return;
    }

    setPasswordSaving(true);
    try {
      await apiClient.put('/users/me/password', {
        current_password: passwordForm.currentPassword,
        new_password: passwordForm.newPassword
      });
      showToast('Password updated. Session invalidated — please log in again.', 'success');
      setTimeout(() => {
        if (logout) logout();
      }, 1500);
    } catch (err) {
      setPasswordError(err.message || 'Failed to change password.');
      showToast(err.message || 'Password update failed', 'error');
      setPasswordSaving(false);
    }
  };

  const memberSinceFormatted = useMemo(() => {
    if (!profileData?.created_at) return 'Unknown';
    try {
      const d = new Date(profileData.created_at);
      return d.toLocaleDateString(undefined, {
        year: 'numeric',
        month: 'long',
        day: 'numeric'
      });
    } catch (e) {
      return profileData.created_at;
    }
  }, [profileData?.created_at]);

  if (loading) {
    return (
      <div className="dashboard-stack" style={{ maxWidth: '1020px', margin: '0 auto' }}>
        <SkeletonTable rows={3} />
      </div>
    );
  }

  if (fetchError && !profileData) {
    return (
      <div className="dashboard-stack" style={{ maxWidth: '1020px', margin: '0 auto' }}>
        <AlertBanner
          variant="danger"
          title="Unable to Load Profile"
          action={
            <button type="button" className="btn btn-primary btn-sm" onClick={fetchProfile}>
              <RefreshCw size={14} aria-hidden="true" />
              <span>Retry Connection</span>
            </button>
          }
        >
          {fetchError}
        </AlertBanner>
      </div>
    );
  }

  return (
    <div className="dashboard-stack" style={{ maxWidth: '1020px', margin: '0 auto', paddingBottom: '48px' }}>
      <AlertBanner variant="teal" icon={Shield} role="note" title="Academic Prototype Notice">
        Not certified clinical software. All patient data, vitals, and physician attributes shown in this view must be synthetic only.
      </AlertBanner>

      <div className="card" style={{ marginBottom: 0 }}>
        <div className="workspace-header" style={{ gap: '20px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '20px', flexWrap: 'wrap' }}>
            <div
              aria-hidden="true"
              style={{
                width: '72px',
                height: '72px',
                borderRadius: '50%',
                background: isDoctor
                  ? 'linear-gradient(135deg, var(--teal) 0%, var(--teal-hover) 100%)'
                  : 'linear-gradient(135deg, var(--primary) 0%, var(--primary-hover) 100%)',
                color: '#FFFFFF',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '1.875rem',
                fontWeight: 700,
                flexShrink: 0,
                boxShadow: 'var(--shadow-sm)'
              }}
            >
              {profileData?.name ? profileData.name[0].toUpperCase() : 'U'}
            </div>

            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                <h1 className="workspace-heading" style={{ fontSize: '1.5rem' }}>
                  {profileData?.name || 'Unnamed User'}
                </h1>
                <span className={`badge ${isDoctor ? 'badge-primary' : 'badge-teal'}`} style={{ textTransform: 'capitalize' }}>
                  {profileData?.role}
                </span>
                {isDoctor && (
                  <span className="badge badge-warning" title="Academic prototype verification authority">
                    {profileData?.verification_status || 'unverified'}
                  </span>
                )}
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '18px', marginTop: '8px', color: 'var(--text-muted)', fontSize: '0.875rem', flexWrap: 'wrap' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <Mail size={15} aria-hidden="true" />
                  <span>{profileData?.email}</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <Calendar size={15} aria-hidden="true" />
                  <span>Member since {memberSinceFormatted}</span>
                </div>
              </div>
            </div>
          </div>

          <div className="action-row">
            {!isEditing ? (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setIsEditing(true)}
              >
                <Edit2 size={16} aria-hidden="true" />
                <span>Edit Profile</span>
              </button>
            ) : (
              <div className="action-row">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={handleCancelEdit}
                  disabled={saving}
                >
                  <X size={16} aria-hidden="true" />
                  <span>Cancel</span>
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleSaveProfile}
                  disabled={saving || !isDirty}
                  aria-busy={saving}
                >
                  {saving ? (
                    <>
                      <span className="spinner-inline" aria-hidden="true" />
                      <span>Saving...</span>
                    </>
                  ) : (
                    <>
                      <Save size={16} aria-hidden="true" />
                      <span>Save Changes</span>
                    </>
                  )}
                </button>
              </div>
            )}
          </div>
        </div>

        {saveError && (
          <AlertBanner variant="danger" style={{ marginTop: '20px' }}>
            {saveError}
          </AlertBanner>
        )}
      </div>

      {isEditing && (
        <div className="profile-edit-banner" style={{ margin: 0 }}>
          <div className="profile-edit-banner-icon" aria-hidden="true">
            <Sparkles size={18} />
          </div>
          <div style={{ flex: 1 }}>
            <div className="profile-edit-banner-title">
              <span>{isDoctor ? 'Editing Clinician Workspace Profile' : 'Editing Personal & Health Demographics'}</span>
              <span className="profile-edit-banner-chip">EDIT MODE ACTIVE</span>
            </div>
            <div className="profile-edit-banner-desc">
              {isDoctor
                ? 'Update your practitioner contact details and biographical information. Click Save Changes in the top bar to apply updates.'
                : 'Update your legal demographics, primary phone number, and emergency contact details. Click Save Changes in the top bar to apply updates.'}
            </div>
          </div>
        </div>
      )}

      <div className="profile-page-grid">
        <div className="profile-card-modern">
          <div className="profile-card-modern-header">
            <div className="profile-card-modern-title">
              <div className="profile-card-header-icon primary" aria-hidden="true">
                <User size={18} />
              </div>
              <div>
                <div className="card-title" style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--text)' }}>
                  Personal Details
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '1px' }}>
                  Identity attributes &amp; verified communications
                </div>
              </div>
            </div>
            <span className="profile-field-tag required">Identity</span>
          </div>

          <div className="profile-card-modern-body">
            <div className="profile-edit-field">
              <div className="profile-field-label-row">
                <label className="profile-field-label" htmlFor="input-name">
                  <User size={13} aria-hidden="true" />
                  <span>Full Legal Name</span>
                </label>
                <span className="profile-field-tag required">Required</span>
              </div>
              {isEditing ? (
                <>
                  <div className="profile-input-wrap">
                    <div className="profile-input-icon" aria-hidden="true">
                      <User size={16} />
                    </div>
                    <input
                      id="input-name"
                      type="text"
                      className="profile-input-control"
                      value={formData.name}
                      onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                      placeholder="e.g. Jane Doe"
                      required
                    />
                  </div>
                  <div className="profile-field-hint">Legal patient name bound to health certificates and prescriptions.</div>
                </>
              ) : (
                <div className="profile-view-tile">
                  <div className="profile-view-value">
                    <User size={16} color="var(--primary)" aria-hidden="true" />
                    <span>{profileData?.name || <span className="profile-view-value muted">Not provided</span>}</span>
                  </div>
                  <span className="profile-field-tag">Legal</span>
                </div>
              )}
            </div>

            <div className="profile-edit-field">
              <div className="profile-field-label-row">
                <span className="profile-field-label">
                  <Mail size={13} aria-hidden="true" />
                  <span>Email Address (Account Identifier)</span>
                </span>
                <span className="profile-field-tag locked">
                  <Lock size={10} style={{ display: 'inline', marginRight: '3px' }} aria-hidden="true" />
                  Immutable
                </span>
              </div>
              <div className="profile-view-tile readonly">
                <div className="profile-view-value">
                  <Mail size={16} color="var(--text-muted)" aria-hidden="true" />
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{profileData?.email}</span>
                </div>
                <Lock size={14} color="var(--teal-text)" aria-hidden="true" />
              </div>
              <div className="profile-field-hint">Cryptographic root account identifier (cannot be modified).</div>
            </div>

            <div className="profile-edit-field">
              <div className="profile-field-label-row">
                <label className="profile-field-label" htmlFor="input-phone">
                  <Phone size={13} aria-hidden="true" />
                  <span>Primary Phone Number</span>
                </label>
                <span className="profile-field-tag optional">Optional</span>
              </div>
              {isEditing ? (
                <>
                  <div className="profile-input-wrap">
                    <div className="profile-input-icon" aria-hidden="true">
                      <Phone size={16} />
                    </div>
                    <input
                      id="input-phone"
                      type="tel"
                      className="profile-input-control"
                      value={formData.phone}
                      onChange={(e) => setFormData({ ...formData, phone: e.target.value })}
                      placeholder="+1 (555) 019-2834"
                    />
                  </div>
                  <div className="profile-field-hint">Direct number for clinical notifications and consultation reminders.</div>
                </>
              ) : (
                <div className="profile-view-tile">
                  <div className="profile-view-value">
                    <Phone size={16} color={profileData?.phone ? 'var(--primary)' : 'var(--text-light)'} aria-hidden="true" />
                    <span>{profileData?.phone || <span className="profile-view-value muted">Not provided</span>}</span>
                  </div>
                </div>
              )}
            </div>

            {!isDoctor && (
              <>
                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-dob">
                      <Calendar size={13} aria-hidden="true" />
                      <span>Date of Birth</span>
                    </label>
                    <span className="profile-field-tag">Demographic</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <Calendar size={16} />
                        </div>
                        <input
                          id="input-dob"
                          type="date"
                          className="profile-input-control"
                          value={formData.date_of_birth}
                          onChange={(e) => setFormData({ ...formData, date_of_birth: e.target.value })}
                        />
                      </div>
                      <div className="profile-field-hint">Calibrates age-adjusted biometric analysis baselines.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <Calendar size={16} color={profileData?.date_of_birth || profileData?.dob ? 'var(--primary)' : 'var(--text-light)'} aria-hidden="true" />
                        <span>{profileData?.date_of_birth || profileData?.dob || <span className="profile-view-value muted">Not provided</span>}</span>
                      </div>
                    </div>
                  )}
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-gender">
                      <UserCheck size={13} aria-hidden="true" />
                      <span>Biological Sex / Gender</span>
                    </label>
                    <span className="profile-field-tag">Demographic</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <UserCheck size={16} />
                        </div>
                        <select
                          id="input-gender"
                          className="profile-input-control"
                          value={formData.gender}
                          onChange={(e) => setFormData({ ...formData, gender: e.target.value })}
                        >
                          <option value="">Select gender</option>
                          <option value="Female">Female</option>
                          <option value="Male">Male</option>
                          <option value="Non-Binary">Non-Binary</option>
                          <option value="Other">Other</option>
                          <option value="Prefer not to say">Prefer not to say</option>
                        </select>
                      </div>
                      <div className="profile-field-hint">Calibrates standard physiological reference ranges.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <UserCheck size={16} color={profileData?.gender ? 'var(--primary)' : 'var(--text-light)'} aria-hidden="true" />
                        <span>{profileData?.gender || <span className="profile-view-value muted">Not provided</span>}</span>
                      </div>
                    </div>
                  )}
                </div>
              </>
            )}

            {isDoctor && (
              <div className="profile-edit-field">
                <div className="profile-field-label-row">
                  <label className="profile-field-label" htmlFor="input-yoe">
                    <Award size={13} aria-hidden="true" />
                    <span>Years of Experience</span>
                  </label>
                  <span className="profile-field-tag locked">Experience</span>
                </div>
                {isEditing ? (
                  <>
                    <div className="profile-input-wrap">
                      <div className="profile-input-icon" aria-hidden="true">
                        <Award size={16} />
                      </div>
                      <input
                        id="input-yoe"
                        type="number"
                        min="0"
                        max="70"
                        className="profile-input-control"
                        value={formData.years_of_experience}
                        onChange={(e) => setFormData({ ...formData, years_of_experience: e.target.value })}
                        placeholder="e.g. 12"
                      />
                    </div>
                    <div className="profile-field-hint">Active post-residency clinical experience.</div>
                  </>
                ) : (
                  <div className="profile-view-tile">
                    <div className="profile-view-value">
                      <Award size={16} color="var(--teal)" aria-hidden="true" />
                      <span>
                        {profileData?.years_of_experience !== null && profileData?.years_of_experience !== undefined
                          ? `${profileData.years_of_experience} years`
                          : <span className="profile-view-value muted">Not provided</span>}
                      </span>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="profile-card-modern">
          <div className="profile-card-modern-header">
            <div className="profile-card-modern-title">
              <div className={`profile-card-header-icon ${isDoctor ? 'doctor' : 'medical'}`} aria-hidden="true">
                {isDoctor ? <Stethoscope size={18} /> : <Heart size={18} />}
              </div>
              <div>
                <div className="card-title" style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--text)' }}>
                  {isDoctor ? 'Clinical & Professional Credentials' : 'Medical & Emergency Info'}
                </div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '1px' }}>
                  {isDoctor ? 'Verified hospital practice & specialization' : 'Critical triage parameters & contact chain'}
                </div>
              </div>
            </div>
            <span className={`profile-field-tag ${isDoctor ? 'locked' : 'clinical'}`}>
              {isDoctor ? 'Regulated Practice' : 'Emergency Triage'}
            </span>
          </div>

          <div className="profile-card-modern-body">
            {!isDoctor ? (
              <>
                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-bloodgroup">
                      <Activity size={13} aria-hidden="true" />
                      <span>Blood Group</span>
                    </label>
                    <span className="profile-field-tag clinical">Clinical</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <Activity size={16} />
                        </div>
                        <select
                          id="input-bloodgroup"
                          className="profile-input-control"
                          value={formData.blood_group}
                          onChange={(e) => setFormData({ ...formData, blood_group: e.target.value })}
                        >
                          <option value="">Select blood group</option>
                          <option value="A+">A positive (A+)</option>
                          <option value="A-">A negative (A-)</option>
                          <option value="B+">B positive (B+)</option>
                          <option value="B-">B negative (B-)</option>
                          <option value="AB+">AB positive (AB+)</option>
                          <option value="AB-">AB negative (AB-)</option>
                          <option value="O+">O positive (O+)</option>
                          <option value="O-">O negative (O-)</option>
                        </select>
                      </div>
                      <div className="profile-field-hint">Essential physiological metric for emergency triage envelopes.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <Activity size={16} color="var(--danger)" aria-hidden="true" />
                        {profileData?.blood_group ? (
                          <span className="profile-blood-pill">
                            <Droplet size={12} aria-hidden="true" />
                            <span>{profileData.blood_group}</span>
                          </span>
                        ) : (
                          <span className="profile-view-value muted">Not provided</span>
                        )}
                      </div>
                      <span className="profile-field-tag clinical">ABO/Rh</span>
                    </div>
                  )}
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-allergies">
                      <AlertTriangle size={13} aria-hidden="true" />
                      <span>Known Allergies</span>
                    </label>
                    <span className="profile-field-tag clinical">Alert</span>
                  </div>
                  {isEditing ? (
                    <>
                      <textarea
                        id="input-allergies"
                        className="profile-textarea-control"
                        rows={2}
                        value={formData.known_allergies}
                        onChange={(e) => setFormData({ ...formData, known_allergies: e.target.value })}
                        placeholder="e.g. Penicillin, Latex, Sulfa drugs"
                        maxLength={500}
                      />
                      <div className="profile-field-hint">Critical for emergency medication delivery and cross-reactivity prevention.</div>
                    </>
                  ) : (
                    <>
                      {profileData?.known_allergies ? (
                        <div className="profile-allergy-alert">
                          <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: '2px' }} aria-hidden="true" />
                          <div>
                            <strong>Reported Allergies: </strong>
                            <span>{profileData.known_allergies}</span>
                          </div>
                        </div>
                      ) : (
                        <div className="profile-view-tile">
                          <div className="profile-view-value">
                            <AlertTriangle size={16} color="var(--text-light)" aria-hidden="true" />
                            <span className="profile-view-value muted">No known drug allergies recorded</span>
                          </div>
                          <span className="profile-field-tag optional">Clear</span>
                        </div>
                      )}
                    </>
                  )}
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-emergency-name">
                      <User size={13} aria-hidden="true" />
                      <span>Emergency Contact Name</span>
                    </label>
                    <span className="profile-field-tag emergency">Emergency</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <User size={16} />
                        </div>
                        <input
                          id="input-emergency-name"
                          type="text"
                          className="profile-input-control"
                          value={formData.emergency_contact_name}
                          onChange={(e) => setFormData({ ...formData, emergency_contact_name: e.target.value })}
                          placeholder="e.g. John Doe (Spouse / Guardian)"
                        />
                      </div>
                      <div className="profile-field-hint">Primary contact person authorized during emergency triage.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <User size={16} color={profileData?.emergency_contact_name ? 'var(--warning)' : 'var(--text-light)'} aria-hidden="true" />
                        <span>{profileData?.emergency_contact_name || <span className="profile-view-value muted">Not provided</span>}</span>
                      </div>
                      <span className="profile-field-tag emergency">Next of Kin</span>
                    </div>
                  )}
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-emergency-phone">
                      <Phone size={13} aria-hidden="true" />
                      <span>Emergency Contact Phone</span>
                    </label>
                    <span className="profile-field-tag emergency">Emergency</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <Phone size={16} />
                        </div>
                        <input
                          id="input-emergency-phone"
                          type="tel"
                          className="profile-input-control"
                          value={formData.emergency_contact_phone}
                          onChange={(e) => setFormData({ ...formData, emergency_contact_phone: e.target.value })}
                          placeholder="+1 (555) 019-9922"
                        />
                      </div>
                      <div className="profile-field-hint">Direct telephone number for immediate crisis notification.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <Phone size={16} color={profileData?.emergency_contact_phone ? 'var(--warning)' : 'var(--text-light)'} aria-hidden="true" />
                        <span>{profileData?.emergency_contact_phone || <span className="profile-view-value muted">Not provided</span>}</span>
                      </div>
                      <span className="profile-field-tag emergency">24/7 Priority</span>
                    </div>
                  )}
                </div>
              </>
            ) : (
              <>
                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-spec">
                      <Activity size={13} aria-hidden="true" />
                      <span>Specialization</span>
                    </label>
                    <span className="profile-field-tag locked">Verified</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <Activity size={16} />
                        </div>
                        <input
                          id="input-spec"
                          type="text"
                          className="profile-input-control"
                          value={formData.specialization}
                          onChange={(e) => setFormData({ ...formData, specialization: e.target.value })}
                          placeholder="e.g. Cardiology, Internal Medicine"
                        />
                      </div>
                      <div className="profile-field-hint">Primary medical specialty for peer consultation.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <Activity size={16} color="var(--teal)" aria-hidden="true" />
                        <span>{profileData?.specialization || <span className="profile-view-value muted">Not provided</span>}</span>
                      </div>
                    </div>
                  )}
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-license">
                      <Shield size={13} aria-hidden="true" />
                      <span>Medical License Number</span>
                    </label>
                    <span className="profile-field-tag locked">Verified</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <Shield size={16} />
                        </div>
                        <input
                          id="input-license"
                          type="text"
                          className="profile-input-control"
                          value={formData.license_number}
                          onChange={(e) => setFormData({ ...formData, license_number: e.target.value })}
                          placeholder="e.g. MED-89210"
                        />
                      </div>
                      <div className="profile-field-hint">Cryptographically checked state practitioner license.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <Shield size={16} color="var(--teal)" aria-hidden="true" />
                        <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>
                          {profileData?.license_number || <span className="profile-view-value muted">Not provided</span>}
                        </span>
                      </div>
                    </div>
                  )}
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-hosp">
                      <Building2 size={13} aria-hidden="true" />
                      <span>Hospital Affiliation</span>
                    </label>
                    <span className="profile-field-tag locked">Verified</span>
                  </div>
                  {isEditing ? (
                    <>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon" aria-hidden="true">
                          <Building2 size={16} />
                        </div>
                        <input
                          id="input-hosp"
                          type="text"
                          className="profile-input-control"
                          value={formData.hospital_or_clinic}
                          onChange={(e) => setFormData({ ...formData, hospital_or_clinic: e.target.value })}
                          placeholder="e.g. Metropolitan Medical Pavilion"
                        />
                      </div>
                      <div className="profile-field-hint">Primary healthcare facility affiliation.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile">
                      <div className="profile-view-value">
                        <Building2 size={16} color="var(--teal)" aria-hidden="true" />
                        <span>{profileData?.hospital_or_clinic || profileData?.hospital_affiliation || <span className="profile-view-value muted">Not provided</span>}</span>
                      </div>
                    </div>
                  )}
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="input-bio">
                      <FileText size={13} aria-hidden="true" />
                      <span>Clinical Bio</span>
                    </label>
                    {isEditing && (
                      <span className="profile-field-tag optional">{formData.bio.length} / 500 chars</span>
                    )}
                  </div>
                  {isEditing ? (
                    <>
                      <textarea
                        id="input-bio"
                        className="profile-textarea-control"
                        rows={3}
                        value={formData.bio}
                        onChange={(e) => setFormData({ ...formData, bio: e.target.value })}
                        placeholder="Brief clinical background or research interests..."
                        maxLength={500}
                      />
                      <div className="profile-field-hint">Summary of clinical expertise and patient care focus.</div>
                    </>
                  ) : (
                    <div className="profile-view-tile" style={{ minHeight: '60px', alignItems: 'flex-start' }}>
                      <div className="profile-view-value" style={{ whiteSpace: 'pre-wrap', lineHeight: 1.5 }}>
                        {profileData?.bio || <span className="profile-view-value muted">Not provided</span>}
                      </div>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      </div>

      <div className="profile-card-modern">
        <div className="profile-card-modern-header">
          <div className="profile-card-modern-title">
            <div className="profile-card-header-icon crypto" aria-hidden="true">
              <Lock size={18} />
            </div>
            <div>
              <div className="card-title" style={{ fontSize: '0.95rem', fontWeight: 700, color: 'var(--text)' }}>
                Cryptographic Identity &amp; Security Settings
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: '1px' }}>
                Session authentication, public key fingerprints &amp; credentials
              </div>
            </div>
          </div>
          <span className="profile-field-tag locked">Session Protected</span>
        </div>

        <div className="profile-card-modern-body">
          <div className="telemetry-grid">
            <div className="detail-tile">
              <span className="profile-field-label">Account Authority</span>
              <div className="profile-view-value" style={{ fontSize: '1.05rem', fontWeight: 700, textTransform: 'capitalize' }}>
                {profileData?.role} Level Access
              </div>
              <div className="profile-field-hint">
                {isDoctor ? 'Authorized for patient key envelope receipt' : 'Full cryptographic custody over uploaded packages'}
              </div>
            </div>

            <div className="detail-tile">
              <span className="profile-field-label">CSRF Defense</span>
              <div className="profile-view-value" style={{ fontSize: '1.05rem', fontWeight: 700, color: 'var(--success-text)' }}>
                Stateless Double-Submit
              </div>
              <div className="profile-field-hint">
                SameSite=Strict cookie + X-CSRF-Token header bound to JWT
              </div>
            </div>
          </div>

          {profileData?.public_key_fingerprint && (
            <div className="detail-tile" style={{ gap: '8px' }}>
              <div className="workspace-header" style={{ width: '100%' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <KeyRound size={16} color="var(--primary)" aria-hidden="true" />
                  <span className="profile-field-label">RSA-OAEP-2048 Public Key Fingerprint</span>
                </div>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={handleCopyFingerprint}
                >
                  {copiedFingerprint ? <Check size={14} color="var(--success)" aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
                  <span>{copiedFingerprint ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <code
                className="mono-code tabular-nums"
                style={{
                  fontSize: '0.875rem',
                  background: 'var(--surface)',
                  padding: '8px 12px',
                  width: '100%',
                  overflowWrap: 'anywhere'
                }}
              >
                {profileData.public_key_fingerprint}
              </code>
              <div className="profile-field-hint">
                SPKI DER SHA-256 fingerprint displayed to patients prior to envelope wrapping.
              </div>
            </div>
          )}

          <div style={{ borderTop: '1px solid var(--border)', paddingTop: '16px' }}>
            {!showPasswordSection ? (
              <div className="workspace-header">
                <div>
                  <div style={{ fontSize: '0.9375rem', fontWeight: 600, color: 'var(--text)' }}>
                    Change Account Password
                  </div>
                  <div style={{ fontSize: '0.8125rem', color: 'var(--text-muted)', marginTop: '2px' }}>
                    Requires verification of current password and resets active session cookies.
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setShowPasswordSection(true)}
                >
                  <Lock size={15} aria-hidden="true" />
                  <span>Change Password</span>
                </button>
              </div>
            ) : (
              <form onSubmit={handleChangePassword} className="dashboard-stack" style={{ gap: '16px' }}>
                <div className="workspace-header">
                  <div style={{ fontSize: '0.9375rem', fontWeight: 700, color: 'var(--text)' }}>
                    Update Account Password
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => {
                      setShowPasswordSection(false);
                      setPasswordError(null);
                      setPasswordForm({ currentPassword: '', newPassword: '', confirmPassword: '' });
                    }}
                  >
                    Cancel
                  </button>
                </div>

                <div className="telemetry-grid">
                  <div className="profile-edit-field">
                    <label htmlFor="pwd-current" className="profile-field-label">
                      <Lock size={13} aria-hidden="true" />
                      <span>Current Password</span>
                    </label>
                    <div className="profile-input-wrap">
                      <div className="profile-input-icon" aria-hidden="true">
                        <Lock size={16} />
                      </div>
                      <input
                        id="pwd-current"
                        type="password"
                        className="profile-input-control"
                        value={passwordForm.currentPassword}
                        onChange={(e) => setPasswordForm({ ...passwordForm, currentPassword: e.target.value })}
                        placeholder="Current password"
                        required
                      />
                    </div>
                  </div>

                  <div className="profile-edit-field">
                    <label htmlFor="pwd-new" className="profile-field-label">
                      <Lock size={13} aria-hidden="true" />
                      <span>New Password (min 8 chars)</span>
                    </label>
                    <div className="profile-input-wrap">
                      <div className="profile-input-icon" aria-hidden="true">
                        <Lock size={16} />
                      </div>
                      <input
                        id="pwd-new"
                        type="password"
                        className="profile-input-control"
                        value={passwordForm.newPassword}
                        onChange={(e) => setPasswordForm({ ...passwordForm, newPassword: e.target.value })}
                        placeholder="New password"
                        required
                      />
                    </div>
                  </div>

                  <div className="profile-edit-field">
                    <label htmlFor="pwd-confirm" className="profile-field-label">
                      <Lock size={13} aria-hidden="true" />
                      <span>Confirm New Password</span>
                    </label>
                    <div className="profile-input-wrap">
                      <div className="profile-input-icon" aria-hidden="true">
                        <Lock size={16} />
                      </div>
                      <input
                        id="pwd-confirm"
                        type="password"
                        className="profile-input-control"
                        value={passwordForm.confirmPassword}
                        onChange={(e) => setPasswordForm({ ...passwordForm, confirmPassword: e.target.value })}
                        placeholder="Confirm new password"
                        required
                      />
                    </div>
                  </div>
                </div>

                <AlertBanner variant="warning">
                  Notice: After changing your password, your active session will be invalidated immediately. You will be redirected to the sign-in screen.
                </AlertBanner>

                {passwordError && (
                  <AlertBanner variant="danger">{passwordError}</AlertBanner>
                )}

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px' }}>
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={passwordSaving}
                  >
                    {passwordSaving ? (
                      <>
                        <span className="spinner-inline" aria-hidden="true" />
                        <span>Updating Password...</span>
                      </>
                    ) : (
                      <>
                        <Lock size={15} aria-hidden="true" />
                        <span>Confirm &amp; Change Password</span>
                      </>
                    )}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      </div>

      <ConfirmModal
        isOpen={confirmDiscardOpen}
        onClose={() => setConfirmDiscardOpen(false)}
        onConfirm={() => {
          setConfirmDiscardOpen(false);
          resetProfileForm();
        }}
        title="Discard Profile Changes"
        message="You have unsaved changes. Discard modifications and revert to saved profile?"
        confirmLabel="Discard Changes"
        variant="danger"
      />
    </div>
  );
}
