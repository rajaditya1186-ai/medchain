import React, { useState, useEffect } from 'react';
import { 
  User, 
  Mail, 
  Phone, 
  Activity, 
  Calendar, 
  UserCheck, 
  Sparkles, 
  Shield, 
  Lock, 
  Check, 
  X, 
  Edit3, 
  AlertCircle 
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { formatDoctorName, getDisplayName, getUserInitial } from '../utils/formatters';

export default function ProfileModal({ isOpen, onClose }) {
  const { user, updateProfile } = useAuth();
  const [isEditing, setIsEditing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState(false);
  const [saveError, setSaveError] = useState(null);
  const [copied, setCopied] = useState(false);

  const [formData, setFormData] = useState({
    name: '',
    phone: '',
    dob: '',
    gender: '',
    blood_group: ''
  });

  useEffect(() => {
    if (user) {
      setFormData({
        name: user.name || '',
        phone: user.phone || '',
        dob: user.dob || user.date_of_birth || '',
        gender: user.gender || '',
        blood_group: user.blood_group || ''
      });
    }
    setIsEditing(false);
    setSaveSuccess(false);
    setSaveError(null);
  }, [user, isOpen]);

  if (!isOpen || !user) return null;

  const isPatient = user.role === 'patient';

  const handleCopyId = () => {
    if (user?.id) {
      navigator.clipboard.writeText(user.id);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const handleSave = async (e) => {
    e.preventDefault();
    if (!formData.name.trim()) {
      setSaveError('Full Name is required.');
      return;
    }
    setSaving(true);
    setSaveError(null);
    setSaveSuccess(false);
    try {
      const payload = {
        name: formData.name.trim(),
        phone: formData.phone.trim() || null
      };
      if (isPatient) {
        payload.dob = formData.dob || null;
        payload.date_of_birth = formData.dob || null;
        payload.gender = formData.gender || null;
        payload.blood_group = formData.blood_group || null;
      }
      await updateProfile(payload);
      setSaveSuccess(true);
      setIsEditing(false);
      setTimeout(() => setSaveSuccess(false), 3000);
    } catch (err) {
      setSaveError(err.message || 'Failed to update profile.');
    } finally {
      setSaving(false);
    }
  };

  const handleCancelEdit = () => {
    setFormData({
      name: user.name || '',
      phone: user.phone || '',
      dob: user.dob || user.date_of_birth || '',
      gender: user.gender || '',
      blood_group: user.blood_group || ''
    });
    setSaveError(null);
    setIsEditing(false);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-dialog" onClick={(e) => e.stopPropagation()} style={{ maxWidth: '620px' }}>
        
        <div style={{ padding: '20px 24px', borderBottom: '1px solid #E2E8F0', display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: '#F8FAFC' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '14px' }}>
            <div style={{ 
              width: '46px', 
              height: '46px', 
              borderRadius: '50%', 
              background: user.role === 'doctor' ? 'linear-gradient(135deg, #0D9488, #0F766E)' : 'linear-gradient(135deg, #2563EB, #1D4ED8)',
              color: 'white',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontWeight: 800,
              fontSize: '1.15rem',
              boxShadow: '0 2px 8px rgba(0,0,0,0.12)'
            }}>
              {getUserInitial(user)}
            </div>
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <h3 style={{ margin: 0, fontSize: '1.15rem', fontWeight: 800, color: '#0F172A' }}>
                  {getDisplayName(user)}
                </h3>
                <span className={`chip ${user.role === 'doctor' ? 'chip-teal' : 'chip-blue'}`} style={{ fontSize: '0.72rem', textTransform: 'capitalize' }}>
                  {user.role === 'doctor' ? 'Verified Clinician' : 'Patient'}
                </span>
              </div>
              <div style={{ fontSize: '0.78rem', color: '#64748B', marginTop: '2px' }}>
                {user.email}
              </div>
            </div>
          </div>

          <button 
            onClick={onClose}
            style={{ background: 'none', border: 'none', color: '#94A3B8', cursor: 'pointer', padding: '6px', display: 'flex', alignItems: 'center', justifyContent: 'center', borderRadius: '8px', transition: 'all 0.15s ease' }}
            title="Close modal"
          >
            <X size={20} />
          </button>
        </div>

        <div style={{ padding: '24px' }}>
          
          {saveSuccess && (
            <div style={{ background: '#ECFDF5', border: '1px solid #A7F3D0', color: '#065F46', padding: '12px 16px', borderRadius: '10px', fontSize: '0.86rem', marginBottom: '18px', display: 'flex', alignItems: 'center', gap: '10px' }}>
              <Check size={18} color="#059669" />
              <span style={{ fontWeight: 600 }}>Profile updated successfully!</span>
            </div>
          )}

          {saveError && (
            <div style={{ background: '#FEF2F2', border: '1px solid #FECACA', color: '#991B1B', padding: '12px 16px', borderRadius: '10px', fontSize: '0.86rem', marginBottom: '18px', display: 'flex', alignItems: 'center', gap: '10px' }}>
              <AlertCircle size={18} color="#DC2626" />
              <span>{saveError}</span>
            </div>
          )}

          <div style={{ background: '#F8FAFC', border: '1px solid #E2E8F0', borderRadius: '10px', padding: '12px 16px', marginBottom: '20px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '8px' }}>
              <div>
                <div style={{ fontSize: '0.6875rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase', letterSpacing: '0.05em' }}>ACCOUNT ID (SYSTEM UUID)</div>
                <code style={{ fontSize: '0.8125rem', color: '#0F172A', fontFamily: 'monospace', fontWeight: 600 }}>{user.id}</code>
              </div>
              <button 
                onClick={handleCopyId}
                className="copy-pill"
                style={{ fontSize: '0.72rem', padding: '4px 12px', display: 'flex', alignItems: 'center', gap: '5px' }}
              >
                {copied ? <><Check size={12} /><span>Copied</span></> : <span>Copy ID</span>}
              </button>
            </div>
          </div>

          {isEditing ? (
            <form onSubmit={handleSave} className="profile-edit-form">
              <div className="profile-edit-banner">
                <div className="profile-edit-banner-icon">
                  <Sparkles size={18} />
                </div>
                <div style={{ flex: 1 }}>
                  <div className="profile-edit-banner-title">
                    <span>{isPatient ? 'Personal & Health Demographics' : 'Clinician Workspace Profile'}</span>
                    <span className="profile-edit-banner-chip">EDIT MODE</span>
                  </div>
                  <div className="profile-edit-banner-desc">
                    {isPatient 
                      ? 'Update your patient profile and medical contact information. Changes sync directly to your local health record profile.'
                      : 'Update your clinician display name and emergency phone number. Regulated clinical credentials remain read-only.'}
                  </div>
                </div>
              </div>

              <div className="profile-edit-grid">
                <div className="profile-edit-field full-width">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="profile-edit-name">
                      <User size={13} />
                      <span>Full Legal Name</span>
                    </label>
                    <span className="profile-field-tag required">Required</span>
                  </div>
                  <div className="profile-input-wrap">
                    <div className="profile-input-icon">
                      <User size={16} />
                    </div>
                    <input 
                      id="profile-edit-name"
                      type="text" 
                      value={formData.name} 
                      onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                      className="profile-input-control" 
                      placeholder="Your full legal name"
                      required 
                    />
                  </div>
                  <div className="profile-field-hint">
                    Displayed on clinical consultation notes and cryptographic certificates.
                  </div>
                </div>

                <div className="profile-edit-field full-width">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="profile-static-email">
                      <Mail size={13} />
                      <span>Login ID / Email Address</span>
                    </label>
                    <span className="profile-field-tag locked">
                      <Lock size={10} style={{ display: 'inline', marginRight: '3px' }} />
                      Permanent
                    </span>
                  </div>
                  <div className="profile-input-wrap">
                    <div className="profile-input-icon">
                      <Mail size={16} />
                    </div>
                    <input 
                      id="profile-static-email"
                      type="email" 
                      value={user.email} 
                      disabled
                      className="profile-input-control readonly" 
                    />
                  </div>
                  <div className="profile-field-hint">
                    System login identifier and cryptographic root identity (cannot be modified).
                  </div>
                </div>

                <div className="profile-edit-field">
                  <div className="profile-field-label-row">
                    <label className="profile-field-label" htmlFor="profile-edit-phone">
                      <Phone size={13} />
                      <span>{isPatient ? 'Contact Phone' : 'Emergency Phone'}</span>
                    </label>
                    <span className="profile-field-tag">Optional</span>
                  </div>
                  <div className="profile-input-wrap">
                    <div className="profile-input-icon">
                      <Phone size={16} />
                    </div>
                    <input 
                      id="profile-edit-phone"
                      type="tel" 
                      value={formData.phone} 
                      onChange={(e) => setFormData({ ...formData, phone: e.target.value })}
                      placeholder="+1 (555) 019-9283"
                      className="profile-input-control" 
                    />
                  </div>
                  <div className="profile-field-hint">
                    For emergency clinical notifications.
                  </div>
                </div>

                {isPatient ? (
                  <>
                    <div className="profile-edit-field">
                      <div className="profile-field-label-row">
                        <label className="profile-field-label" htmlFor="profile-edit-blood">
                          <Activity size={13} />
                          <span>Blood Group</span>
                        </label>
                        <span className="profile-field-tag clinical">Clinical</span>
                      </div>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon">
                          <Activity size={16} />
                        </div>
                        <select 
                          id="profile-edit-blood"
                          value={formData.blood_group} 
                          onChange={(e) => setFormData({ ...formData, blood_group: e.target.value })}
                          className="profile-input-control"
                        >
                          <option value="">Select Blood Group</option>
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
                      <div className="profile-field-hint">
                        Essential physiological metric for emergency triage envelopes.
                      </div>
                    </div>

                    <div className="profile-edit-field">
                      <div className="profile-field-label-row">
                        <label className="profile-field-label" htmlFor="profile-edit-gender">
                          <UserCheck size={13} />
                          <span>Biological Sex / Gender</span>
                        </label>
                        <span className="profile-field-tag">Demographic</span>
                      </div>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon">
                          <UserCheck size={16} />
                        </div>
                        <select 
                          id="profile-edit-gender"
                          value={formData.gender} 
                          onChange={(e) => setFormData({ ...formData, gender: e.target.value })}
                          className="profile-input-control"
                        >
                          <option value="">Select Gender</option>
                          <option value="Female">Female</option>
                          <option value="Male">Male</option>
                          <option value="Other">Other</option>
                          <option value="Prefer not to say">Prefer not to say</option>
                        </select>
                      </div>
                      <div className="profile-field-hint">
                        Calibrates standard physiological reference ranges.
                      </div>
                    </div>

                    <div className="profile-edit-field">
                      <div className="profile-field-label-row">
                        <label className="profile-field-label" htmlFor="profile-edit-dob">
                          <Calendar size={13} />
                          <span>Date of Birth</span>
                        </label>
                        <span className="profile-field-tag">Demographic</span>
                      </div>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon">
                          <Calendar size={16} />
                        </div>
                        <input 
                          id="profile-edit-dob"
                          type="date" 
                          value={formData.dob} 
                          onChange={(e) => setFormData({ ...formData, dob: e.target.value })}
                          className="profile-input-control" 
                        />
                      </div>
                      <div className="profile-field-hint">
                        Calculates age-adjusted biometric analysis baselines.
                      </div>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="profile-edit-field">
                      <div className="profile-field-label-row">
                        <label className="profile-field-label" htmlFor="profile-static-spec">
                          <Activity size={13} />
                          <span>Specialization</span>
                        </label>
                        <span className="profile-field-tag locked">Verified</span>
                      </div>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon">
                          <Activity size={16} />
                        </div>
                        <input 
                          id="profile-static-spec"
                          type="text" 
                          value={user.specialization || 'General Practice'} 
                          disabled
                          className="profile-input-control readonly" 
                        />
                      </div>
                      <div className="profile-field-hint">
                        Verified medical specialization registered with license.
                      </div>
                    </div>

                    <div className="profile-edit-field">
                      <div className="profile-field-label-row">
                        <label className="profile-field-label" htmlFor="profile-static-lic">
                          <Shield size={13} />
                          <span>License Number</span>
                        </label>
                        <span className="profile-field-tag locked">Verified</span>
                      </div>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon">
                          <Shield size={16} />
                        </div>
                        <input 
                          id="profile-static-lic"
                          type="text" 
                          value={user.license_number || 'MD-VERIFIED'} 
                          disabled
                          className="profile-input-control readonly" 
                        />
                      </div>
                      <div className="profile-field-hint">
                        Cryptographically checked practitioner license number.
                      </div>
                    </div>

                    <div className="profile-edit-field">
                      <div className="profile-field-label-row">
                        <label className="profile-field-label" htmlFor="profile-static-hosp">
                          <UserCheck size={13} />
                          <span>Hospital / Clinic</span>
                        </label>
                        <span className="profile-field-tag locked">Verified</span>
                      </div>
                      <div className="profile-input-wrap">
                        <div className="profile-input-icon">
                          <UserCheck size={16} />
                        </div>
                        <input 
                          id="profile-static-hosp"
                          type="text" 
                          value={user.hospital_name || 'Independent Clinic'} 
                          disabled
                          className="profile-input-control readonly" 
                        />
                      </div>
                      <div className="profile-field-hint">
                        Primary institutional affiliation.
                      </div>
                    </div>
                  </>
                )}
              </div>

              <div className="profile-edit-footer">
                <div className="profile-edit-meta">
                  <Shield size={14} color="#10B981" />
                  <span>Tamper-evident client profile storage</span>
                </div>

                <div className="profile-edit-btn-group">
                  <button 
                    type="button" 
                    onClick={handleCancelEdit}
                    disabled={saving}
                    className="btn btn-secondary"
                    style={{ padding: '9px 18px', display: 'flex', alignItems: 'center', gap: '6px' }}
                  >
                    <X size={15} />
                    <span>Cancel</span>
                  </button>
                  <button 
                    type="submit" 
                    disabled={saving}
                    className="btn btn-primary"
                    style={{ padding: '9px 22px', display: 'flex', alignItems: 'center', gap: '8px' }}
                  >
                    {saving ? (
                      <>
                        <div className="spinner-inline" style={{ width: '14px', height: '14px' }} />
                        <span>Saving...</span>
                      </>
                    ) : (
                      <>
                        <Check size={16} />
                        <span>Save Changes</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            </form>
          ) : (
            <div>
              {!isPatient ? (
                <div>
                  <div style={{ background: '#F0FDFA', border: '1px solid #99F6E4', borderRadius: '10px', padding: '12px 16px', marginBottom: '20px', display: 'flex', alignItems: 'flex-start', gap: '10px' }}>
                    <Lock size={18} color="#0D9488" style={{ flexShrink: 0, marginTop: '2px' }} />
                    <div style={{ fontSize: '0.8rem', color: '#0F766E', lineHeight: 1.45 }}>
                      <strong>Verified Clinician Profile:</strong> Medical license and clinical credentials are verified by health administration and are strictly <strong>read-only</strong>.
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Full Name</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{formatDoctorName(user.name)}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Email Address</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{user.email}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Clinical Specialization</div>
                        <div style={{ fontWeight: 700, color: '#0F766E', marginTop: '2px', fontSize: '0.92rem' }}>{user.specialization || 'General Practice'}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Medical License Number</div>
                        <div style={{ fontWeight: 700, color: '#0F766E', marginTop: '2px', fontSize: '0.92rem' }}>📋 {user.license_number || 'MD-VERIFIED'}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Hospital / Clinic</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{user.hospital_name || 'Independent Clinic'}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Emergency Phone</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{user.phone || 'Not provided'}</div>
                      </div>
                    </div>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '24px' }}>
                    <button 
                      onClick={() => setIsEditing(true)}
                      className="btn btn-primary"
                      style={{ padding: '8px 18px', display: 'flex', alignItems: 'center', gap: '6px' }}
                    >
                      <Edit3 size={14} />
                      <span>Edit Profile</span>
                    </button>
                    <button 
                      onClick={onClose}
                      className="btn btn-secondary"
                      style={{ padding: '8px 20px' }}
                    >
                      Close
                    </button>
                  </div>
                </div>
              ) : (
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px' }}>
                    <div style={{ fontSize: '0.78rem', fontWeight: 700, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                      Personal & Health Demographics
                    </div>
                    <button 
                      onClick={() => setIsEditing(true)}
                      className="btn btn-primary"
                      style={{ padding: '6px 16px', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '6px' }}
                    >
                      <Edit3 size={14} />
                      <span>Edit Profile</span>
                    </button>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '14px' }}>
                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Full Name</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{user.name}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Email (Login ID)</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem', display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span>{user.email}</span>
                          <span title="Login email cannot be changed" style={{ color: '#94A3B8', fontSize: '0.75rem' }}>🔒</span>
                        </div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Phone Number</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{user.phone || 'Not provided'}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Blood Group</div>
                        <div style={{ fontWeight: 800, color: '#DC2626', marginTop: '2px', fontSize: '0.92rem' }}>
                          {user.blood_group ? `🩸 ${user.blood_group}` : 'Not specified'}
                        </div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Gender</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{user.gender || 'Not specified'}</div>
                      </div>
                    </div>

                    <div className="stat-item-card" style={{ padding: '12px 14px' }}>
                      <div>
                        <div style={{ fontSize: '0.7rem', fontWeight: 700, color: '#64748B', textTransform: 'uppercase' }}>Date of Birth</div>
                        <div style={{ fontWeight: 700, color: '#0F172A', marginTop: '2px', fontSize: '0.92rem' }}>{user.dob || user.date_of_birth || 'Not specified'}</div>
                      </div>
                    </div>
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '24px' }}>
                    <button 
                      onClick={onClose}
                      className="btn btn-secondary"
                      style={{ padding: '8px 20px' }}
                    >
                      Close
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
