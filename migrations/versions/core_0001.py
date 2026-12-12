"""Standalone identity schema. Frozen at the first public release."""

from alembic import op
import sqlalchemy as sa

revision = "core_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('audit_events',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('actor_user_id', sa.String(length=36), nullable=True),
        sa.Column('action', sa.String(length=128), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('request_id', sa.String(length=128), nullable=True),
        sa.Column('ip_address', sa.String(length=64), nullable=True),
        sa.Column('user_agent', sa.String(length=512), nullable=True),
        sa.Column('metadata_json', sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_audit_events_action'), 'audit_events', ['action'], unique=False)
    op.create_index(op.f('ix_audit_events_actor_user_id'), 'audit_events', ['actor_user_id'], unique=False)
    op.create_index(op.f('ix_audit_events_created_at'), 'audit_events', ['created_at'], unique=False)
    op.create_index(op.f('ix_audit_events_request_id'), 'audit_events', ['request_id'], unique=False)
    op.create_table('crypto_profiles',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('profile_type', sa.String(length=32), nullable=False),
        sa.Column('provider_name', sa.String(length=128), nullable=False),
        sa.Column('certification_info', sa.Text(), nullable=True),
        sa.Column('key_ref', sa.String(length=512), nullable=True),
        sa.Column('certificate_ref', sa.String(length=512), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('environment', sa.String(length=32), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name', 'environment', name='uq_crypto_profiles_name_environment')
    )
    op.create_index('ix_crypto_profiles_type_enabled', 'crypto_profiles', ['profile_type', 'enabled'], unique=False)
    op.create_table('identity_providers',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('provider_type', sa.String(length=32), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('secret_ref', sa.String(length=512), nullable=True),
        sa.Column('secret_ciphertext', sa.Text(), nullable=True),
        sa.Column('environment', sa.String(length=32), nullable=False),
        sa.Column('last_checked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('published', sa.Boolean(), nullable=False),
        sa.Column('schema_version', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_table('mail_feedback_mutex',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_table('mail_suppressions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('recipient_hash', sa.String(length=64), nullable=False),
        sa.Column('scope_key', sa.String(length=36), nullable=False),
        sa.Column('category', sa.String(length=16), nullable=False),
        sa.Column('reason', sa.String(length=24), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('released_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('recipient_hash', 'scope_key', 'category', name='uq_mail_suppression_scope')
    )
    op.create_index(op.f('ix_mail_suppressions_recipient_hash'), 'mail_suppressions', ['recipient_hash'], unique=False)
    op.create_table('mail_worker_heartbeats',
        sa.Column('worker_id', sa.String(length=128), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('stopped_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('worker_id')
    )
    op.create_index('ix_mail_worker_heartbeats_seen', 'mail_worker_heartbeats', ['last_seen_at'], unique=False)
    op.create_table('phone_denylist',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('phone_hash', sa.String(length=128), nullable=False),
        sa.Column('phone_masked', sa.String(length=32), nullable=False),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_phone_denylist_phone_hash'), 'phone_denylist', ['phone_hash'], unique=True)
    op.create_table('sms_providers',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('published', sa.Boolean(), nullable=False),
        sa.Column('priority', sa.Integer(), nullable=False),
        sa.Column('environment', sa.String(length=32), nullable=False),
        sa.Column('adapter_type', sa.String(length=32), nullable=False),
        sa.Column('api_base_url', sa.Text(), nullable=False),
        sa.Column('sender_id', sa.String(length=64), nullable=True),
        sa.Column('template_id', sa.String(length=128), nullable=True),
        sa.Column('auth_method', sa.String(length=32), nullable=False),
        sa.Column('secret_ref', sa.String(length=512), nullable=True),
        sa.Column('secret_ciphertext', sa.Text(), nullable=True),
        sa.Column('allowed_regions', sa.JSON(), nullable=False),
        sa.Column('daily_budget_limit', sa.Integer(), nullable=True),
        sa.Column('per_message_cost_limit', sa.Integer(), nullable=True),
        sa.Column('timeout_seconds', sa.Integer(), nullable=False),
        sa.Column('retry_policy', sa.JSON(), nullable=False),
        sa.Column('circuit_breaker', sa.JSON(), nullable=False),
        sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('config_schema_version', sa.Integer(), nullable=False),
        sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_checked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_sms_providers_enabled_published', 'sms_providers', ['enabled', 'published'], unique=False)
    op.create_index('ix_sms_providers_priority', 'sms_providers', ['priority'], unique=False)
    op.create_table('system_settings',
        sa.Column('key', sa.String(length=128), nullable=False),
        sa.Column('value', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('key')
    )
    op.create_table('users',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('email', sa.String(length=320), nullable=True),
        sa.Column('normalized_email', sa.String(length=320), nullable=True),
        sa.Column('phone', sa.String(length=32), nullable=True),
        sa.Column('username', sa.String(length=64), nullable=True),
        sa.Column('display_name', sa.String(length=100), nullable=True),
        sa.Column('password_hash', sa.Text(), nullable=True),
        sa.Column('must_change_password', sa.Boolean(), nullable=False),
        sa.Column('provisioned_by_client', sa.String(length=128), nullable=True),
        sa.Column('provisioned_reference', sa.String(length=128), nullable=True),
        sa.Column('role', sa.String(length=32), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('is_superuser', sa.Boolean(), nullable=False),
        sa.Column('email_verified', sa.Boolean(), nullable=False),
        sa.Column('ownership_state', sa.String(length=16), server_default='legacy', nullable=False),
        sa.Column('phone_verified', sa.Boolean(), nullable=False),
        sa.Column('mfa_required', sa.Boolean(), nullable=False),
        sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('failed_login_count', sa.Integer(), nullable=False),
        sa.Column('session_epoch', sa.Integer(), server_default='0', nullable=False),
        sa.Column('credentials_revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint('session_epoch >= 0', name='ck_user_session_epoch'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('normalized_email', name='uq_users_normalized_email'),
        sa.UniqueConstraint('phone', name='uq_users_phone'),
        sa.UniqueConstraint('provisioned_by_client', 'provisioned_reference', name='uq_users_provisioned_reference'),
        sa.UniqueConstraint('username', name='uq_users_username')
    )
    op.create_index(op.f('ix_users_normalized_email'), 'users', ['normalized_email'], unique=False)
    op.create_index(op.f('ix_users_phone'), 'users', ['phone'], unique=False)
    op.create_index(op.f('ix_users_username'), 'users', ['username'], unique=False)
    op.create_table('admin_config_events',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('actor_user_id', sa.String(length=36), nullable=True),
        sa.Column('entity_type', sa.String(length=64), nullable=False),
        sa.Column('entity_id', sa.String(length=128), nullable=True),
        sa.Column('action', sa.String(length=128), nullable=False),
        sa.Column('diff_json', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['actor_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_admin_config_events_actor_created', 'admin_config_events', ['actor_user_id', 'created_at'], unique=False)
    op.create_index('ix_admin_config_events_entity_created', 'admin_config_events', ['entity_type', 'entity_id', 'created_at'], unique=False)
    op.create_table('admin_sessions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('method', sa.String(length=16), nullable=False),
        sa.Column('device_label', sa.String(length=64), nullable=False),
        sa.Column('masked_address', sa.String(length=48), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('token_hash')
    )
    op.create_index('ix_admin_sessions_owner_activity', 'admin_sessions', ['user_id', 'revoked_at', 'last_seen_at'], unique=False)
    op.create_table('backup_codes',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('code_hash', sa.String(length=128), nullable=False),
        sa.Column('set_id', sa.String(length=36), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('used_ip_address', sa.String(length=64), nullable=True),
        sa.Column('used_user_agent', sa.String(length=512), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'code_hash', name='uq_backup_codes_user_hash')
    )
    op.create_index(op.f('ix_backup_codes_code_hash'), 'backup_codes', ['code_hash'], unique=False)
    op.create_index(op.f('ix_backup_codes_set_id'), 'backup_codes', ['set_id'], unique=False)
    op.create_index('ix_backup_codes_user_set', 'backup_codes', ['user_id', 'set_id'], unique=False)
    op.create_table('client_applications',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=160), nullable=False),
        sa.Column('client_id', sa.String(length=128), nullable=False),
        sa.Column('client_secret_hash', sa.Text(), nullable=True),
        sa.Column('client_type', sa.String(length=32), nullable=False),
        sa.Column('redirect_uris', sa.JSON(), nullable=False),
        sa.Column('allowed_origins', sa.JSON(), nullable=False),
        sa.Column('scopes', sa.JSON(), nullable=False),
        sa.Column('grant_types', sa.JSON(), nullable=False),
        sa.Column('grant_epoch', sa.Integer(), server_default='0', nullable=False),
        sa.Column('require_pkce', sa.Boolean(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('created_by_user_id', sa.String(length=36), nullable=True),
        sa.Column('display_domain', sa.String(length=253), nullable=True),
        sa.Column('login_description', sa.String(length=240), nullable=True),
        sa.Column('login_logo_dark', sa.String(length=255), nullable=True),
        sa.Column('login_logo_light', sa.String(length=255), nullable=True),
        sa.Column('show_on_login', sa.Boolean(), server_default='false', nullable=False),
        sa.Column('is_operator_service', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('login_order', sa.Integer(), server_default='0', nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_client_applications_client_id'), 'client_applications', ['client_id'], unique=True)
    op.create_table('crypto_provider_checks',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('profile_id', sa.String(length=36), nullable=False),
        sa.Column('check_type', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('checked_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['profile_id'], ['crypto_profiles.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_crypto_provider_checks_profile_id', 'crypto_provider_checks', ['profile_id'], unique=False)
    op.create_table('external_identities',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('provider_id', sa.String(length=36), nullable=False),
        sa.Column('provider_subject', sa.String(length=256), nullable=False),
        sa.Column('binding_protocol', sa.String(length=12), server_default='legacy', nullable=False),
        sa.Column('binding_issuer', sa.Text(), nullable=True),
        sa.Column('binding_region', sa.String(length=3), nullable=True),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('claims', sa.JSON(), nullable=False),
        sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['provider_id'], ['identity_providers.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('provider_id', 'provider_subject', name='uq_external_identities_provider_subject')
    )
    op.create_index('ix_external_identities_user_id', 'external_identities', ['user_id'], unique=False)
    op.create_table('identity_provider_checks',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('provider_id', sa.String(length=36), nullable=False),
        sa.Column('check_type', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('checked_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['provider_id'], ['identity_providers.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_identity_provider_checks_provider_id', 'identity_provider_checks', ['provider_id'], unique=False)
    op.create_table('mail_template_revisions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('event_key', sa.String(length=64), nullable=False),
        sa.Column('locale', sa.String(length=2), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('subject', sa.String(length=200), nullable=False),
        sa.Column('text_body', sa.Text(), nullable=False),
        sa.Column('author_user_id', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("event_key IN ('email_verify', 'password_reset', 'magic_link', 'email_otp', 'mfa_backup_code_used', 'mfa_factor_changed', 'step_up')", name='ck_mail_template_revision_event_key'),
        sa.CheckConstraint("locale IN ('ru', 'en')", name='ck_mail_template_revision_locale'),
        sa.ForeignKeyConstraint(['author_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('event_key', 'locale', 'version', name='uq_mail_template_revision_version'),
        sa.UniqueConstraint('id', 'event_key', 'locale', name='uq_mail_template_revision_identity_scope')
    )
    op.create_index('ix_mail_template_revision_scope_created', 'mail_template_revisions', ['event_key', 'locale', 'created_at'], unique=False)
    op.create_table('mail_transport_revisions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('host', sa.String(length=255), nullable=False),
        sa.Column('port', sa.Integer(), nullable=False),
        sa.Column('tls_mode', sa.String(length=16), nullable=False),
        sa.Column('username', sa.String(length=320), nullable=True),
        sa.Column('from_address', sa.String(length=320), nullable=False),
        sa.Column('reply_to', sa.String(length=320), nullable=True),
        sa.Column('secret_ref', sa.String(length=512), nullable=True),
        sa.Column('secret_ciphertext', sa.Text(), nullable=True),
        sa.Column('created_by_user_id', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('version')
    )
    op.create_table('mfa_factors',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('factor_type', sa.String(length=32), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('secret_ciphertext', sa.Text(), nullable=True),
        sa.Column('public_id', sa.String(length=256), nullable=True),
        sa.Column('credential', sa.JSON(), nullable=False),
        sa.Column('confirmed', sa.Boolean(), nullable=False),
        sa.Column('last_used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_totp_step', sa.BigInteger(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_table('one_time_tokens',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('purpose', sa.String(length=64), nullable=False),
        sa.Column('destination', sa.String(length=320), nullable=False),
        sa.Column('token_hash', sa.String(length=128), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('extra', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_one_time_tokens_destination'), 'one_time_tokens', ['destination'], unique=False)
    op.create_index(op.f('ix_one_time_tokens_purpose'), 'one_time_tokens', ['purpose'], unique=False)
    op.create_index('ix_one_time_tokens_purpose_hash', 'one_time_tokens', ['purpose', 'token_hash'], unique=False)
    op.create_index(op.f('ix_one_time_tokens_token_hash'), 'one_time_tokens', ['token_hash'], unique=False)
    op.create_table('registration_receipts',
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('region', sa.String(length=3), nullable=False),
        sa.Column('operator', sa.String(length=256), nullable=False),
        sa.Column('policy_revision', sa.String(length=80), nullable=False),
        sa.Column('terms_revision', sa.String(length=80), nullable=False),
        sa.Column('consent_revision', sa.String(length=80), nullable=True),
        sa.Column('language', sa.String(length=8), nullable=False),
        sa.Column('accepted_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('documents', sa.JSON(), nullable=False),
        sa.CheckConstraint("region IN ('RU', 'INT')", name='ck_registration_region'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('user_id')
    )
    op.create_table('saml_assertion_replays',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('provider_id', sa.String(length=36), nullable=False),
        sa.Column('assertion_id', sa.String(length=256), nullable=False),
        sa.Column('response_id', sa.String(length=256), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['provider_id'], ['identity_providers.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('provider_id', 'assertion_id', name='uq_saml_replay_provider_assertion')
    )
    op.create_index('ix_saml_assertion_replays_expires_at', 'saml_assertion_replays', ['expires_at'], unique=False)
    op.create_table('signed_operations',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('profile_id', sa.String(length=36), nullable=False),
        sa.Column('operation_type', sa.String(length=96), nullable=False),
        sa.Column('actor_user_id', sa.String(length=36), nullable=True),
        sa.Column('subject_id', sa.String(length=160), nullable=False),
        sa.Column('nonce', sa.String(length=128), nullable=False),
        sa.Column('payload_hash', sa.String(length=128), nullable=False),
        sa.Column('payload_hash_algorithm', sa.String(length=64), nullable=False),
        sa.Column('signed_payload', sa.JSON(), nullable=False),
        sa.Column('signature', sa.Text(), nullable=False),
        sa.Column('certificate_subject', sa.String(length=512), nullable=True),
        sa.Column('certificate_thumbprint', sa.String(length=160), nullable=True),
        sa.Column('verification_status', sa.String(length=32), nullable=False),
        sa.Column('verification_details', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['actor_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['profile_id'], ['crypto_profiles.id'], ondelete='RESTRICT'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('profile_id', 'nonce', name='uq_signed_operations_profile_nonce')
    )
    op.create_index('ix_signed_operations_actor_created', 'signed_operations', ['actor_user_id', 'created_at'], unique=False)
    op.create_index('ix_signed_operations_operation_type', 'signed_operations', ['operation_type'], unique=False)
    op.create_table('signing_key_refs',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('profile_id', sa.String(length=36), nullable=False),
        sa.Column('kid', sa.String(length=128), nullable=False),
        sa.Column('alg', sa.String(length=64), nullable=False),
        sa.Column('use', sa.String(length=32), nullable=False),
        sa.Column('key_ref', sa.String(length=512), nullable=False),
        sa.Column('certificate_ref', sa.String(length=512), nullable=True),
        sa.Column('active', sa.Boolean(), nullable=False),
        sa.Column('not_before', sa.DateTime(timezone=True), nullable=True),
        sa.Column('not_after', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['profile_id'], ['crypto_profiles.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('profile_id', 'kid', name='uq_signing_key_refs_profile_kid')
    )
    op.create_index('ix_signing_key_refs_profile_active', 'signing_key_refs', ['profile_id', 'active'], unique=False)
    op.create_table('sms_delivery_events',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('provider_id', sa.String(length=36), nullable=True),
        sa.Column('destination_hash', sa.String(length=128), nullable=False),
        sa.Column('destination_masked', sa.String(length=32), nullable=False),
        sa.Column('purpose', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('provider_message_id', sa.String(length=128), nullable=True),
        sa.Column('correlation_id', sa.String(length=64), nullable=False),
        sa.Column('cost', sa.Integer(), nullable=True),
        sa.Column('error_code', sa.String(length=128), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('delivered_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('metadata_json', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['provider_id'], ['sms_providers.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_sms_delivery_events_correlation_id'), 'sms_delivery_events', ['correlation_id'], unique=False)
    op.create_index(op.f('ix_sms_delivery_events_destination_hash'), 'sms_delivery_events', ['destination_hash'], unique=False)
    op.create_index('ix_sms_delivery_events_provider_created', 'sms_delivery_events', ['provider_id', 'created_at'], unique=False)
    op.create_index('ix_sms_delivery_events_status_created', 'sms_delivery_events', ['status', 'created_at'], unique=False)
    op.create_table('user_sessions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('authenticated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('user_agent', sa.String(length=512), nullable=True),
        sa.Column('ip_address', sa.String(length=64), nullable=True),
        sa.Column('browser_hash', sa.String(length=128), nullable=True),
        sa.Column('ui_nonce_hash', sa.String(length=128), nullable=True),
        sa.Column('ui_expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('access_expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("kind IN ('browser', 'api', 'legacy')", name='ck_user_session_kind'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_user_sessions_owner_seen', 'user_sessions', ['user_id', 'last_seen_at'], unique=False)
    op.create_table('application_users',
        sa.Column('client_application_id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('source', sa.String(length=24), nullable=False),
        sa.CheckConstraint("source IN ('oauth', 'direct_auth', 'provisioning')", name='ck_application_users_source'),
        sa.ForeignKeyConstraint(['client_application_id'], ['client_applications.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('client_application_id', 'user_id')
    )
    op.create_index('ix_application_users_user_id', 'application_users', ['user_id'], unique=False)
    op.create_table('auth_codes',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('code_hash', sa.String(length=128), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('client_id', sa.String(length=128), nullable=False),
        sa.Column('redirect_uri', sa.Text(), nullable=False),
        sa.Column('code_challenge', sa.String(length=256), nullable=False),
        sa.Column('code_challenge_method', sa.String(length=16), nullable=False),
        sa.Column('scope', sa.Text(), nullable=False),
        sa.Column('nonce', sa.String(length=256), nullable=True),
        sa.Column('access_version', sa.Integer(), server_default='0', nullable=False),
        sa.Column('user_session_id', sa.String(length=36), nullable=True),
        sa.Column('ui_nonce_hash', sa.String(length=128), nullable=True),
        sa.Column('session_epoch', sa.Integer(), server_default='0', nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_session_id'], ['user_sessions.id'], name='fk_auth_codes_user_session', ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_auth_codes_client_id'), 'auth_codes', ['client_id'], unique=False)
    op.create_index(op.f('ix_auth_codes_code_hash'), 'auth_codes', ['code_hash'], unique=True)
    op.create_index(op.f('ix_auth_codes_user_session_id'), 'auth_codes', ['user_session_id'], unique=False)
    op.create_table('client_admin_assignments',
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('client_application_id', sa.String(length=36), nullable=False),
        sa.Column('granted_by_user_id', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['client_application_id'], ['client_applications.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['granted_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('user_id', 'client_application_id')
    )
    op.create_index('ix_client_admin_assignments_client', 'client_admin_assignments', ['client_application_id'], unique=False)
    op.create_table('external_identity_events',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('provider_id', sa.String(length=36), nullable=False),
        sa.Column('identity_id', sa.String(length=36), nullable=True),
        sa.Column('user_id', sa.String(length=36), nullable=True),
        sa.Column('event_type', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('metadata_json', sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(['identity_id'], ['external_identities.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['provider_id'], ['identity_providers.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_external_identity_events_provider_id', 'external_identity_events', ['provider_id'], unique=False)
    op.create_index('ix_external_identity_events_user_id', 'external_identity_events', ['user_id'], unique=False)
    op.create_table('mail_channels',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('source', sa.String(length=16), nullable=False),
        sa.Column('active_revision_id', sa.String(length=36), nullable=True),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['active_revision_id'], ['mail_transport_revisions.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_table('mail_delivery_events',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('correlation_id', sa.String(length=36), nullable=False),
        sa.Column('event_key', sa.String(length=64), nullable=False),
        sa.Column('transport_revision_id', sa.String(length=36), nullable=True),
        sa.Column('template_revision_id', sa.String(length=36), nullable=True),
        sa.Column('recipient_masked', sa.String(length=320), nullable=False),
        sa.Column('recipient_hash', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('error_category', sa.String(length=32), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['transport_revision_id'], ['mail_transport_revisions.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_mail_delivery_events_correlation_id'), 'mail_delivery_events', ['correlation_id'], unique=False)
    op.create_table('mail_payloads',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('event_key', sa.String(length=64), nullable=False),
        sa.Column('category', sa.String(length=16), nullable=False),
        sa.Column('subject_ciphertext', sa.Text(), nullable=True),
        sa.Column('text_ciphertext', sa.Text(), nullable=True),
        sa.Column('html_ciphertext', sa.Text(), nullable=True),
        sa.Column('reply_to', sa.String(length=320), nullable=True),
        sa.Column('from_address', sa.String(length=320), nullable=True),
        sa.Column('from_name', sa.String(length=160), nullable=True),
        sa.Column('template_revision_id', sa.String(length=36), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("category = 'security'", name='ck_mail_payload_category'),
        sa.CheckConstraint("event_key IN ('email_verify', 'password_reset', 'magic_link', 'email_otp', 'mfa_backup_code_used', 'mfa_factor_changed', 'step_up')", name='ck_mail_payload_event_key'),
        sa.ForeignKeyConstraint(['template_revision_id'], ['mail_template_revisions.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_mail_payloads_expires_at', 'mail_payloads', ['expires_at'], unique=False)
    op.create_table('mail_template_slots',
        sa.Column('event_key', sa.String(length=64), nullable=False),
        sa.Column('locale', sa.String(length=2), nullable=False),
        sa.Column('draft_revision_id', sa.String(length=36), nullable=True),
        sa.Column('published_revision_id', sa.String(length=36), nullable=True),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.CheckConstraint("event_key IN ('email_verify', 'password_reset', 'magic_link', 'email_otp', 'mfa_backup_code_used', 'mfa_factor_changed', 'step_up')", name='ck_mail_template_slot_event_key'),
        sa.CheckConstraint("locale IN ('ru', 'en')", name='ck_mail_template_slot_locale'),
        sa.CheckConstraint('version >= 1', name='ck_mail_template_slot_version'),
        sa.ForeignKeyConstraint(['draft_revision_id', 'event_key', 'locale'], ['mail_template_revisions.id', 'mail_template_revisions.event_key', 'mail_template_revisions.locale'], name='fk_mail_template_slot_draft_scope'),
        sa.ForeignKeyConstraint(['published_revision_id', 'event_key', 'locale'], ['mail_template_revisions.id', 'mail_template_revisions.event_key', 'mail_template_revisions.locale'], name='fk_mail_template_slot_published_scope'),
        sa.PrimaryKeyConstraint('event_key', 'locale')
    )
    op.create_table('mail_transport_checks',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('revision_id', sa.String(length=36), nullable=False),
        sa.Column('recipient_masked', sa.String(length=320), nullable=False),
        sa.Column('success', sa.Boolean(), nullable=False),
        sa.Column('error_category', sa.String(length=32), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['revision_id'], ['mail_transport_revisions.id'], ),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_mail_transport_checks_revision_id'), 'mail_transport_checks', ['revision_id'], unique=False)
    op.create_table('refresh_tokens',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('client_id', sa.String(length=128), nullable=False),
        sa.Column('token_hash', sa.String(length=128), nullable=False),
        sa.Column('family_id', sa.String(length=36), nullable=False),
        sa.Column('family_expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('authenticated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('issuance_channel', sa.String(length=12), nullable=True),
        sa.Column('client_auth_method', sa.String(length=32), nullable=True),
        sa.Column('scopes', sa.JSON(), nullable=False),
        sa.Column('access_version', sa.Integer(), server_default='0', nullable=False),
        sa.Column('user_session_id', sa.String(length=36), nullable=True),
        sa.Column('session_epoch', sa.Integer(), server_default='0', nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('replaced_by_id', sa.String(length=36), nullable=True),
        sa.Column('ip_address', sa.String(length=64), nullable=True),
        sa.Column('user_agent', sa.String(length=512), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_session_id'], ['user_sessions.id'], name='fk_refresh_tokens_user_session', ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_refresh_tokens_client_id'), 'refresh_tokens', ['client_id'], unique=False)
    op.create_index(op.f('ix_refresh_tokens_family_id'), 'refresh_tokens', ['family_id'], unique=False)
    op.create_index(op.f('ix_refresh_tokens_token_hash'), 'refresh_tokens', ['token_hash'], unique=True)
    op.create_index(op.f('ix_refresh_tokens_user_session_id'), 'refresh_tokens', ['user_session_id'], unique=False)
    op.create_table('user_consents',
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('client_application_id', sa.String(length=36), nullable=False),
        sa.Column('scopes', sa.JSON(), nullable=False),
        sa.Column('granted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('access_version', sa.Integer(), server_default='0', nullable=False),
        sa.CheckConstraint('access_version >= 0', name='ck_user_consent_access_version'),
        sa.ForeignKeyConstraint(['client_application_id'], ['client_applications.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('user_id', 'client_application_id')
    )
    op.create_table('user_session_clients',
        sa.Column('user_session_id', sa.String(length=36), nullable=False),
        sa.Column('client_application_id', sa.String(length=36), nullable=False),
        sa.Column('first_seen_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['client_application_id'], ['client_applications.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_session_id'], ['user_sessions.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('user_session_id', 'client_application_id')
    )
    op.create_table('mail_outbox_messages',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('correlation_id', sa.String(length=36), nullable=False),
        sa.Column('payload_id', sa.String(length=36), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=True),
        sa.Column('one_time_token_id', sa.String(length=36), nullable=True),
        sa.Column('valid_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('priority', sa.Integer(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('wait_reason', sa.String(length=48), nullable=True),
        sa.Column('smtp_started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('smtp_attempt_started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('next_attempt_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('lease_expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('lease_owner', sa.String(length=128), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("status IN ('pending', 'retrying', 'accepted', 'failed', 'skipped', 'uncertain', 'cancelled')", name='ck_mail_outbox_message_status'),
        sa.CheckConstraint('attempts >= 0', name='ck_mail_outbox_message_attempts'),
        sa.CheckConstraint('one_time_token_id IS NULL OR valid_until IS NOT NULL', name='ck_mail_outbox_token_expiry'),
        sa.ForeignKeyConstraint(['one_time_token_id'], ['one_time_tokens.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['payload_id'], ['mail_payloads.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('correlation_id'),
        sa.UniqueConstraint('one_time_token_id', name='uq_mail_outbox_token')
    )
    op.create_index('ix_mail_outbox_lease', 'mail_outbox_messages', ['status', 'lease_expires_at'], unique=False)
    op.create_index('ix_mail_outbox_pick', 'mail_outbox_messages', ['status', 'priority', 'next_attempt_at', 'created_at'], unique=False)


def downgrade():
    raise RuntimeError("The standalone baseline has no earlier release. Restore the previous database backup.")
