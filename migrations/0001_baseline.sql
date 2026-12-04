-- Fresh-install baseline. Historical migrations were consolidated before release.
-- Create final table definitions directly; future changes start at version 0002.

CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;

CREATE TABLE public.accounts (
    id bytea NOT NULL,
    username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9_]{3,32}$'),
    root_ed bytea NOT NULL,
    root_ml bytea NOT NULL,
    active boolean DEFAULT true NOT NULL,
    registered_at_unix_ms bigint,
    CONSTRAINT accounts_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT accounts_registered_at_unix_ms_check CHECK (((registered_at_unix_ms > 0) AND (registered_at_unix_ms <= '9007199254740991'::bigint))),
    CONSTRAINT accounts_root_ed_check CHECK ((octet_length(root_ed) = 32)),
    CONSTRAINT accounts_root_ml_check CHECK ((octet_length(root_ml) = 1952)),
    CONSTRAINT accounts_pkey PRIMARY KEY (id)
);

CREATE TABLE public.auth_challenges (
    id bytea NOT NULL,
    nonce bytea NOT NULL,
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    purpose text NOT NULL,
    expires_at bigint NOT NULL,
    CONSTRAINT auth_challenges_device_id_check CHECK ((octet_length(device_id) = 32)),
    CONSTRAINT auth_challenges_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT auth_challenges_identity_id_check CHECK ((octet_length(identity_id) = 32)),
    CONSTRAINT auth_challenges_nonce_check CHECK ((octet_length(nonce) = 32)),
    CONSTRAINT auth_challenges_purpose_check CHECK ((purpose = ANY (ARRAY['enroll'::text, 'session'::text, 'device'::text]))),
    CONSTRAINT auth_challenges_pkey PRIMARY KEY (id)
);

CREATE TABLE public.bot_catalog_receipts (
    scope_id bytea NOT NULL,
    bot_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT bot_catalog_receipts_pkey PRIMARY KEY (scope_id, bot_id, operation_id)
);

CREATE TABLE public.insights_coverage (
    singleton boolean NOT NULL,
    started_at timestamp with time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    pruned_day bigint DEFAULT 0 NOT NULL,
    CONSTRAINT insights_coverage_singleton_check CHECK (singleton),
    CONSTRAINT insights_coverage_pkey PRIMARY KEY (singleton)
);

CREATE TABLE public.account_control (
    identity_id bytea NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT account_control_revision_check CHECK ((revision > 0)),
    CONSTRAINT account_control_pkey PRIMARY KEY (identity_id),
    CONSTRAINT account_control_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.account_tombstones (
    identity_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    revision bigint NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    root_ed_signature bytea NOT NULL,
    root_ml_signature bytea NOT NULL,
    CONSTRAINT account_tombstones_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT account_tombstones_request_digest_check CHECK ((octet_length(request_digest) = 32)),
    CONSTRAINT account_tombstones_pkey PRIMARY KEY (identity_id),
    CONSTRAINT account_tombstones_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.devices (
    id bytea NOT NULL,
    identity_id bytea NOT NULL,
    certificate bytea NOT NULL,
    active boolean DEFAULT true NOT NULL,
    CONSTRAINT devices_certificate_check CHECK (((octet_length(certificate) >= 1) AND (octet_length(certificate) <= 16384))),
    CONSTRAINT devices_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT devices_pkey PRIMARY KEY (id),
    CONSTRAINT devices_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.notification_sequences (
    identity_id bytea NOT NULL,
    sequence bigint NOT NULL,
    CONSTRAINT notification_sequences_sequence_check CHECK ((sequence > 0)),
    CONSTRAINT notification_sequences_pkey PRIMARY KEY (identity_id),
    CONSTRAINT notification_sequences_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.profile_contributions (
    identity_id bytea NOT NULL,
    community_id bytea NOT NULL,
    public boolean NOT NULL,
    category text NOT NULL,
    amount bigint NOT NULL,
    CONSTRAINT profile_contributions_amount_check CHECK ((amount > 0)),
    CONSTRAINT profile_contributions_category_check CHECK ((category = ANY (ARRAY['messages'::text, 'posts'::text, 'reactions'::text, 'emojisAdded'::text]))),
    CONSTRAINT profile_contributions_community_id_check CHECK ((octet_length(community_id) = ANY (ARRAY[0, 32]))),
    CONSTRAINT profile_contributions_pkey PRIMARY KEY (identity_id, community_id, public, category),
    CONSTRAINT profile_contributions_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id) ON DELETE CASCADE
);

CREATE TABLE public.scopes (
    id bytea NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    key_epoch bigint DEFAULT 1 NOT NULL,
    committed_sequence bigint DEFAULT 0 NOT NULL,
    retained_after bigint DEFAULT 0 NOT NULL,
    parent_id bytea,
    private boolean DEFAULT false NOT NULL,
    metadata bytea,
    owner_identity bytea,
    deleted boolean DEFAULT false NOT NULL,
    kind text DEFAULT 'community'::text NOT NULL,
    chat_permission smallint DEFAULT 0 NOT NULL,
    followers_only boolean DEFAULT false NOT NULL,
    post_object bytea,
    anonymous_only boolean DEFAULT false NOT NULL,
    retention_days integer,
    retention_sequence bigint,
    icon_id bytea,
    icon_still_id bytea,
    slowmode_seconds integer DEFAULT 0 NOT NULL,
    calling_enabled boolean DEFAULT true NOT NULL,
    channel_group_id bytea,
    channel_position integer DEFAULT 0 NOT NULL,
    banner_id bytea,
    banner_still_id bytea,
    post_position bigint,
    visibility_revision bigint DEFAULT 0 NOT NULL,
    category_synced boolean DEFAULT false NOT NULL,
    community_channel_key bytea,
    CONSTRAINT channel_icon_pair CHECK (((icon_still_id IS NULL) OR ((icon_id IS NOT NULL) AND (icon_still_id <> icon_id)))),
    CONSTRAINT community_banner_pair CHECK (((banner_still_id IS NULL) OR ((banner_id IS NOT NULL) AND (banner_still_id <> banner_id)))),
    CONSTRAINT scopes_channel_group_id_check CHECK (((channel_group_id IS NULL) OR (octet_length(channel_group_id) = 16))),
    CONSTRAINT scopes_channel_position_check CHECK (((channel_position >= 0) AND (channel_position <= 10000))),
    CONSTRAINT scopes_chat_permission_check CHECK (((chat_permission >= 0) AND (chat_permission <= 2))),
    CONSTRAINT scopes_check CHECK (((retained_after >= 0) AND (retained_after <= committed_sequence))),
    CONSTRAINT scopes_check1 CHECK (((community_channel_key IS NULL) OR ((NOT private) AND (octet_length(community_channel_key) = 68)))),
    CONSTRAINT scopes_committed_sequence_check CHECK ((committed_sequence >= 0)),
    CONSTRAINT scopes_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT scopes_key_epoch_check CHECK ((key_epoch > 0)),
    CONSTRAINT scopes_kind_check CHECK ((kind = ANY (ARRAY['community'::text, 'direct'::text, 'group'::text, 'profile'::text, 'post'::text, 'bot_private'::text, 'report'::text]))),
    CONSTRAINT scopes_post_object_check CHECK (((post_object IS NULL) OR (octet_length(post_object) = 32))),
    CONSTRAINT scopes_post_position_check CHECK (((post_position >= 0) AND (post_position <= 511))),
    CONSTRAINT scopes_retention_days_check CHECK (((retention_days >= 1) AND (retention_days <= 36500))),
    CONSTRAINT scopes_retention_sequence_check CHECK ((retention_sequence > 0)),
    CONSTRAINT scopes_revision_check CHECK ((revision >= 0)),
    CONSTRAINT scopes_slowmode_seconds_check CHECK ((slowmode_seconds = ANY (ARRAY[0, 60, 300, 600, 1800, 3600, 10800, 28800, 86400]))),
    CONSTRAINT scopes_pkey PRIMARY KEY (id),
    CONSTRAINT scopes_owner_identity_fkey FOREIGN KEY (owner_identity) REFERENCES public.accounts(id),
    CONSTRAINT scopes_parent_id_fkey FOREIGN KEY (parent_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.social_edges (
    actor bytea NOT NULL,
    target bytea NOT NULL,
    kind text NOT NULL,
    state text NOT NULL,
    CONSTRAINT social_edges_check CHECK ((actor <> target)),
    CONSTRAINT social_edges_kind_check CHECK ((kind = ANY (ARRAY['follow'::text, 'block'::text]))),
    CONSTRAINT social_edges_state_check CHECK ((state = ANY (ARRAY['active'::text, 'pending'::text]))),
    CONSTRAINT social_edges_pkey PRIMARY KEY (actor, target, kind),
    CONSTRAINT social_edges_actor_fkey FOREIGN KEY (actor) REFERENCES public.accounts(id),
    CONSTRAINT social_edges_target_fkey FOREIGN KEY (target) REFERENCES public.accounts(id)
);

CREATE TABLE public.social_pairs (
    low_id bytea NOT NULL,
    high_id bytea NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT social_pairs_check CHECK ((low_id < high_id)),
    CONSTRAINT social_pairs_pkey PRIMARY KEY (low_id, high_id),
    CONSTRAINT social_pairs_high_id_fkey FOREIGN KEY (high_id) REFERENCES public.accounts(id),
    CONSTRAINT social_pairs_low_id_fkey FOREIGN KEY (low_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.social_policies (
    identity_id bytea NOT NULL,
    revision bigint NOT NULL,
    approval boolean NOT NULL,
    dm_permission smallint DEFAULT 0 NOT NULL,
    posts_permission smallint DEFAULT 0 NOT NULL,
    post_sharing boolean DEFAULT true NOT NULL,
    post_view_counts_public boolean DEFAULT false NOT NULL,
    CONSTRAINT social_policies_dm_permission_check CHECK (((dm_permission >= 0) AND (dm_permission <= 2))),
    CONSTRAINT social_policies_posts_permission_check CHECK (((posts_permission >= 0) AND (posts_permission <= 2))),
    CONSTRAINT social_policies_pkey PRIMARY KEY (identity_id),
    CONSTRAINT social_policies_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.account_notifications (
    recipient bytea NOT NULL,
    sequence bigint NOT NULL,
    actor bytea NOT NULL,
    device bytea NOT NULL,
    operation bytea NOT NULL,
    kind text NOT NULL,
    occurred_at_ms bigint NOT NULL,
    CONSTRAINT account_notifications_kind_check CHECK ((kind = ANY (ARRAY['follow'::text, 'follow_request'::text]))),
    CONSTRAINT account_notifications_occurred_at_ms_check CHECK (((occurred_at_ms > 0) AND (occurred_at_ms <= '9007199254740991'::bigint))),
    CONSTRAINT account_notifications_sequence_check CHECK ((sequence > 0)),
    CONSTRAINT account_notifications_pkey PRIMARY KEY (recipient, sequence),
    CONSTRAINT account_notifications_recipient_actor_device_operation_key UNIQUE (recipient, actor, device, operation),
    CONSTRAINT account_notifications_actor_fkey FOREIGN KEY (actor) REFERENCES public.accounts(id),
    CONSTRAINT account_notifications_device_fkey FOREIGN KEY (device) REFERENCES public.devices(id),
    CONSTRAINT account_notifications_recipient_fkey FOREIGN KEY (recipient) REFERENCES public.accounts(id)
);

CREATE TABLE public.anonymous_identities (
    device_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    author_id bytea NOT NULL,
    certificate bytea NOT NULL,
    root_ed bytea NOT NULL,
    root_ml bytea NOT NULL,
    author_device bytea NOT NULL,
    CONSTRAINT anonymous_identities_device_id_check CHECK ((octet_length(device_id) = 32)),
    CONSTRAINT anonymous_identities_identity_id_check CHECK ((octet_length(identity_id) = 32)),
    CONSTRAINT anonymous_identities_object_id_check CHECK ((octet_length(object_id) = 32)),
    CONSTRAINT anonymous_identities_identity_id_key UNIQUE (identity_id),
    CONSTRAINT anonymous_identities_pkey PRIMARY KEY (device_id),
    CONSTRAINT anonymous_identities_scope_id_object_id_key UNIQUE (scope_id, object_id),
    CONSTRAINT anonymous_identities_author_device_fkey FOREIGN KEY (author_device) REFERENCES public.devices(id),
    CONSTRAINT anonymous_identities_author_id_fkey FOREIGN KEY (author_id) REFERENCES public.accounts(id),
    CONSTRAINT anonymous_identities_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.blobs (
    id bytea NOT NULL,
    scope_id bytea NOT NULL,
    owner_device bytea NOT NULL,
    length bigint NOT NULL,
    ciphertext_hash bytea NOT NULL,
    state text DEFAULT 'uploading'::text NOT NULL,
    source_sequence bigint,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reclaimed boolean DEFAULT false NOT NULL,
    CONSTRAINT blobs_check CHECK (((state = 'committed'::text) = (source_sequence IS NOT NULL))),
    CONSTRAINT blobs_ciphertext_hash_check CHECK ((octet_length(ciphertext_hash) = 32)),
    CONSTRAINT blobs_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT blobs_length_check CHECK (((length >= 1) AND (length <= 104859200))),
    CONSTRAINT blobs_state_check CHECK ((state = ANY (ARRAY['uploading'::text, 'committed'::text, 'deleted'::text]))),
    CONSTRAINT blobs_pkey PRIMARY KEY (id),
    CONSTRAINT blobs_owner_device_fkey FOREIGN KEY (owner_device) REFERENCES public.devices(id),
    CONSTRAINT blobs_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.bot_identities (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    CONSTRAINT bot_identities_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT bot_identities_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT bot_identities_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.bot_invocations (
    scope_id bytea NOT NULL,
    source_scope bytea NOT NULL,
    root_scope bytea NOT NULL,
    bot_id bytea NOT NULL,
    bot_device bytea NOT NULL,
    invoker_id bytea NOT NULL,
    installation_id bytea NOT NULL,
    catalog_revision bigint NOT NULL,
    command_id bytea NOT NULL,
    required_permissions bigint NOT NULL,
    expires_at bigint NOT NULL,
    reply_object bytea,
    invoker_device bytea NOT NULL,
    displayed_sequence bigint,
    dismissed_sequence bigint,
    embed_scope bytea,
    embed_object bytea,
    embed_revision bigint,
    CONSTRAINT bot_invocations_pkey PRIMARY KEY (scope_id),
    CONSTRAINT bot_invocations_root_scope_fkey FOREIGN KEY (root_scope) REFERENCES public.scopes(id),
    CONSTRAINT bot_invocations_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT bot_invocations_source_scope_fkey FOREIGN KEY (source_scope) REFERENCES public.scopes(id)
);

CREATE TABLE public.channel_audience (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    CONSTRAINT channel_audience_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT channel_audience_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT channel_audience_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.channel_groups (
    scope_id bytea NOT NULL,
    id bytea NOT NULL,
    sequence bigint NOT NULL,
    "position" integer NOT NULL,
    deleted boolean DEFAULT false NOT NULL,
    CONSTRAINT channel_groups_id_check CHECK ((octet_length(id) = 16)),
    CONSTRAINT channel_groups_position_check CHECK ((("position" >= 0) AND ("position" <= 10000))),
    CONSTRAINT channel_groups_sequence_check CHECK ((sequence > 0)),
    CONSTRAINT channel_groups_pkey PRIMARY KEY (scope_id, id),
    CONSTRAINT channel_groups_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.channel_message_cooldowns (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    accepted_at_ms bigint NOT NULL,
    CONSTRAINT channel_message_cooldowns_accepted_at_ms_check CHECK ((accepted_at_ms >= 0)),
    CONSTRAINT channel_message_cooldowns_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT channel_message_cooldowns_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id) ON DELETE CASCADE,
    CONSTRAINT channel_message_cooldowns_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id) ON DELETE CASCADE
);

CREATE TABLE public.channel_overwrites (
    scope_id bytea NOT NULL,
    subject_kind smallint NOT NULL,
    subject_id bytea NOT NULL,
    allow_bits bigint NOT NULL,
    deny_bits bigint NOT NULL,
    pending_view boolean DEFAULT false NOT NULL,
    CONSTRAINT channel_overwrites_allow_bits_check CHECK ((allow_bits >= 0)),
    CONSTRAINT channel_overwrites_check CHECK (((deny_bits >= 0) AND ((allow_bits & deny_bits) = 0))),
    CONSTRAINT channel_overwrites_subject_id_check CHECK ((octet_length(subject_id) = 32)),
    CONSTRAINT channel_overwrites_subject_kind_check CHECK (((subject_kind >= 0) AND (subject_kind <= 2))),
    CONSTRAINT channel_overwrites_pkey PRIMARY KEY (scope_id, subject_kind, subject_id),
    CONSTRAINT channel_overwrites_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.community_audit (
    ordinal bigint GENERATED ALWAYS AS IDENTITY (     SEQUENCE NAME public.community_audit_ordinal_seq     START WITH 1     INCREMENT BY 1     NO MINVALUE     NO MAXVALUE     CACHE 1 ) NOT NULL,
    community bytea NOT NULL,
    scope_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    actor bytea NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    accepted_ms bigint NOT NULL,
    CONSTRAINT community_audit_pkey PRIMARY KEY (ordinal),
    CONSTRAINT community_audit_community_fkey FOREIGN KEY (community) REFERENCES public.scopes(id),
    CONSTRAINT community_audit_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.community_listing_receipts (
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    scope_id bytea NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT community_listing_receipts_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT community_listing_receipts_request_digest_check CHECK ((octet_length(request_digest) = 32)),
    CONSTRAINT community_listing_receipts_pkey PRIMARY KEY (identity_id, device_id, operation_id),
    CONSTRAINT community_listing_receipts_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT community_listing_receipts_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT community_listing_receipts_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.community_listings (
    scope_id bytea NOT NULL,
    revision bigint NOT NULL,
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    listed boolean NOT NULL,
    name text NOT NULL,
    description text NOT NULL,
    verifier bytea NOT NULL,
    record bytea NOT NULL,
    ed bytea NOT NULL,
    ml bytea NOT NULL,
    CONSTRAINT community_listings_ed_check CHECK ((octet_length(ed) = 64)),
    CONSTRAINT community_listings_ml_check CHECK ((octet_length(ml) = 3309)),
    CONSTRAINT community_listings_record_check CHECK ((octet_length(record) <= 16384)),
    CONSTRAINT community_listings_revision_check CHECK ((revision > 0)),
    CONSTRAINT community_listings_verifier_check CHECK ((octet_length(verifier) = 32)),
    CONSTRAINT community_listings_pkey PRIMARY KEY (scope_id),
    CONSTRAINT community_listings_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT community_listings_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT community_listings_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.conversation_requests (
    id bytea NOT NULL,
    scope_id bytea NOT NULL,
    sender_identity bytea NOT NULL,
    sender_device bytea NOT NULL,
    recipient_identity bytea NOT NULL,
    recipient_device bytea NOT NULL,
    expires_at bigint NOT NULL,
    prekey_id bytea,
    prekey_request text,
    completed boolean DEFAULT false NOT NULL,
    CONSTRAINT conversation_requests_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT conversation_requests_pkey PRIMARY KEY (id),
    CONSTRAINT conversation_requests_scope_id_recipient_device_key UNIQUE (scope_id, recipient_device),
    CONSTRAINT conversation_requests_recipient_device_fkey FOREIGN KEY (recipient_device) REFERENCES public.devices(id),
    CONSTRAINT conversation_requests_recipient_identity_fkey FOREIGN KEY (recipient_identity) REFERENCES public.accounts(id),
    CONSTRAINT conversation_requests_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT conversation_requests_sender_device_fkey FOREIGN KEY (sender_device) REFERENCES public.devices(id),
    CONSTRAINT conversation_requests_sender_identity_fkey FOREIGN KEY (sender_identity) REFERENCES public.accounts(id)
);

CREATE TABLE public.device_events (
    identity_id bytea NOT NULL,
    revision bigint NOT NULL,
    operation_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    possession_input bytea NOT NULL,
    possession_ed bytea NOT NULL,
    possession_ml bytea NOT NULL,
    device_id bytea NOT NULL,
    CONSTRAINT device_events_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT device_events_request_digest_check CHECK ((octet_length(request_digest) = 32)),
    CONSTRAINT device_events_revision_check CHECK ((revision > 1)),
    CONSTRAINT device_events_identity_id_operation_id_key UNIQUE (identity_id, operation_id),
    CONSTRAINT device_events_pkey PRIMARY KEY (identity_id, revision),
    CONSTRAINT device_events_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT device_events_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.events (
    scope_id bytea NOT NULL,
    sequence bigint NOT NULL,
    record bytea,
    ed_signature bytea,
    ml_signature bytea,
    redacted_by bigint,
    original_digest bytea,
    accepted_at_ms bigint DEFAULT (floor((EXTRACT(epoch FROM statement_timestamp()) * (1000)::numeric)))::bigint,
    CONSTRAINT events_accepted_at_ms_check CHECK (((accepted_at_ms IS NULL) OR ((accepted_at_ms >= 1) AND (accepted_at_ms <= '9007199254740991'::bigint)))),
    CONSTRAINT events_check CHECK ((((record IS NULL) = (redacted_by IS NOT NULL)) AND ((ed_signature IS NULL) = (record IS NULL)) AND ((ml_signature IS NULL) = (record IS NULL)))),
    CONSTRAINT events_check1 CHECK (((redacted_by IS NULL) OR (octet_length(original_digest) = 32))),
    CONSTRAINT events_ed_signature_check CHECK ((octet_length(ed_signature) = 64)),
    CONSTRAINT events_ml_signature_check CHECK ((octet_length(ml_signature) = 3309)),
    CONSTRAINT events_record_check CHECK (((octet_length(record) >= 1) AND (octet_length(record) <= 1048576))),
    CONSTRAINT events_sequence_check CHECK ((sequence > 0)),
    CONSTRAINT events_pkey PRIMARY KEY (scope_id, sequence),
    CONSTRAINT events_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT events_scope_id_redacted_by_fkey FOREIGN KEY (scope_id, redacted_by) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.history_requests (
    scope_id bytea NOT NULL,
    device_id bytea NOT NULL,
    through_sequence bigint DEFAULT 0 NOT NULL,
    sync_cursor bytea DEFAULT decode(replace(((gen_random_uuid())::text || (gen_random_uuid())::text), '-'::text, ''::text), 'hex'::text) NOT NULL,
    CONSTRAINT history_requests_sync_cursor_check CHECK ((octet_length(sync_cursor) = 32)),
    CONSTRAINT history_requests_through_sequence_check CHECK ((through_sequence >= 0)),
    CONSTRAINT history_requests_pkey PRIMARY KEY (scope_id, device_id),
    CONSTRAINT history_requests_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT history_requests_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.insights_interactions (
    ordinal bigint GENERATED ALWAYS AS IDENTITY (     SEQUENCE NAME public.insights_interactions_ordinal_seq     START WITH 1     INCREMENT BY 1     NO MINVALUE     NO MAXVALUE     CACHE 1 ) NOT NULL,
    scope_id bytea NOT NULL,
    day date NOT NULL,
    actor bytea NOT NULL,
    messages bigint DEFAULT 0 NOT NULL,
    reactions bigint DEFAULT 0 NOT NULL,
    CONSTRAINT insights_interactions_ordinal_key UNIQUE (ordinal),
    CONSTRAINT insights_interactions_pkey PRIMARY KEY (scope_id, day, actor),
    CONSTRAINT insights_interactions_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.insights_intervals (
    ordinal bigint GENERATED ALWAYS AS IDENTITY (     SEQUENCE NAME public.insights_intervals_ordinal_seq     START WITH 1     INCREMENT BY 1     NO MINVALUE     NO MAXVALUE     CACHE 1 ) NOT NULL,
    scope_id bytea NOT NULL,
    device bytea NOT NULL,
    day bigint NOT NULL,
    epoch bigint NOT NULL,
    revision bigint NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    CONSTRAINT insights_intervals_ed_signature_check CHECK ((octet_length(ed_signature) = 64)),
    CONSTRAINT insights_intervals_epoch_check CHECK ((epoch > 0)),
    CONSTRAINT insights_intervals_ml_signature_check CHECK ((octet_length(ml_signature) = 3309)),
    CONSTRAINT insights_intervals_record_check CHECK ((octet_length(record) <= 32768)),
    CONSTRAINT insights_intervals_revision_check CHECK ((revision > 0)),
    CONSTRAINT insights_intervals_pkey PRIMARY KEY (ordinal),
    CONSTRAINT insights_intervals_scope_id_device_day_epoch_key UNIQUE (scope_id, device, day, epoch),
    CONSTRAINT insights_intervals_device_fkey FOREIGN KEY (device) REFERENCES public.devices(id),
    CONSTRAINT insights_intervals_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.insights_membership (
    ordinal bigint GENERATED ALWAYS AS IDENTITY (     SEQUENCE NAME public.insights_membership_ordinal_seq     START WITH 1     INCREMENT BY 1     NO MINVALUE     NO MAXVALUE     CACHE 1 ) NOT NULL,
    community bytea NOT NULL,
    actor bytea NOT NULL,
    joined boolean NOT NULL,
    occurred_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT insights_membership_pkey PRIMARY KEY (ordinal),
    CONSTRAINT insights_membership_community_fkey FOREIGN KEY (community) REFERENCES public.scopes(id)
);

CREATE TABLE public.invitations (
    scope_id bytea NOT NULL,
    verifier bytea NOT NULL UNIQUE,
    issuer bytea NOT NULL,
    issuer_device bytea NOT NULL,
    issued bigint NOT NULL,
    expires bigint,
    max_uses bigint,
    uses bigint DEFAULT 0 NOT NULL,
    automatic boolean NOT NULL,
    revoked boolean DEFAULT false NOT NULL,
    removed boolean DEFAULT false NOT NULL,
    encrypted_preview bytea,
    CONSTRAINT invitation_preview_bound CHECK (((encrypted_preview IS NULL) OR ((octet_length(encrypted_preview) >= 28) AND (octet_length(encrypted_preview) <= 65536)))),
    CONSTRAINT invitations_verifier_check CHECK ((octet_length(verifier) = 32)),
    CONSTRAINT removed_invitation_revoked CHECK (((NOT removed) OR revoked)),
    CONSTRAINT invitations_pkey PRIMARY KEY (scope_id, verifier),
    CONSTRAINT invitations_issuer_device_fkey FOREIGN KEY (issuer_device) REFERENCES public.devices(id),
    CONSTRAINT invitations_issuer_fkey FOREIGN KEY (issuer) REFERENCES public.accounts(id),
    CONSTRAINT invitations_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.invite_policies (
    scope_id bytea NOT NULL,
    enabled boolean NOT NULL,
    approval boolean NOT NULL,
    automatic boolean NOT NULL,
    max_duration bigint,
    max_uses bigint,
    default_duration bigint,
    default_uses bigint,
    no_expiry boolean NOT NULL,
    unlimited boolean NOT NULL,
    CONSTRAINT invite_policies_pkey PRIMARY KEY (scope_id),
    CONSTRAINT invite_policies_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.media_calls (
    id bytea NOT NULL,
    scope_id bytea NOT NULL,
    kind text NOT NULL,
    generation bigint NOT NULL,
    closed boolean DEFAULT false NOT NULL,
    retain_until bigint NOT NULL,
    CONSTRAINT media_calls_generation_check CHECK ((generation > 0)),
    CONSTRAINT media_calls_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT media_calls_kind_check CHECK ((kind = ANY (ARRAY['call'::text, 'activity'::text, 'music'::text]))),
    CONSTRAINT media_calls_pkey PRIMARY KEY (id),
    CONSTRAINT media_calls_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.memberships (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    role text NOT NULL,
    admitted_sequence bigint DEFAULT 0 NOT NULL,
    accepted boolean DEFAULT true NOT NULL,
    ignored_at bigint,
    joined_at timestamp with time zone DEFAULT clock_timestamp(),
    CONSTRAINT memberships_admitted_sequence_check CHECK ((admitted_sequence >= 0)),
    CONSTRAINT memberships_identity_id_check CHECK ((octet_length(identity_id) = 32)),
    CONSTRAINT memberships_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'member'::text]))),
    CONSTRAINT memberships_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT memberships_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.operation_receipts (
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    scope_id bytea NOT NULL,
    sequence bigint NOT NULL,
    revision bigint NOT NULL,
    key_epoch bigint NOT NULL,
    CONSTRAINT operation_receipts_device_id_check CHECK ((octet_length(device_id) = 32)),
    CONSTRAINT operation_receipts_identity_id_check CHECK ((octet_length(identity_id) = 32)),
    CONSTRAINT operation_receipts_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT operation_receipts_request_digest_check CHECK ((octet_length(request_digest) = 32)),
    CONSTRAINT operation_receipts_pkey PRIMARY KEY (identity_id, device_id, operation_id),
    CONSTRAINT operation_receipts_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.post_shares (
    scope_id bytea NOT NULL,
    actor bytea NOT NULL,
    receipt bytea NOT NULL,
    CONSTRAINT post_shares_receipt_check CHECK ((octet_length(receipt) = 32)),
    CONSTRAINT post_shares_pkey PRIMARY KEY (scope_id, actor, receipt),
    CONSTRAINT post_shares_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.post_views (
    scope_id bytea NOT NULL,
    actor bytea NOT NULL,
    last_incremented_at bigint NOT NULL,
    views bigint NOT NULL,
    CONSTRAINT post_views_last_incremented_at_check CHECK ((last_incremented_at >= 0)),
    CONSTRAINT post_views_views_check CHECK (((views >= 1) AND (views <= '9007199254740991'::bigint))),
    CONSTRAINT post_views_pkey PRIMARY KEY (scope_id, actor),
    CONSTRAINT post_views_actor_fkey FOREIGN KEY (actor) REFERENCES public.accounts(id) ON DELETE CASCADE,
    CONSTRAINT post_views_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id) ON DELETE CASCADE
);

CREATE TABLE public.prekey_offers (
    id bytea NOT NULL,
    owner_device bytea NOT NULL,
    recipient_device bytea NOT NULL,
    record bytea,
    ed_signature bytea,
    ml_signature bytea,
    expires_at bigint NOT NULL,
    request_digest bytea NOT NULL,
    issued_at bigint DEFAULT 0 NOT NULL,
    command_window bytea,
    CONSTRAINT prekey_offers_check CHECK ((((record IS NULL) = (ed_signature IS NULL)) AND ((record IS NULL) = (ml_signature IS NULL)))),
    CONSTRAINT prekey_offers_check1 CHECK (((command_window IS NULL) OR ((record IS NOT NULL) AND ((octet_length(command_window) >= 1) AND (octet_length(command_window) <= 65536))))),
    CONSTRAINT prekey_offers_ed_signature_check CHECK ((octet_length(ed_signature) = 64)),
    CONSTRAINT prekey_offers_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT prekey_offers_ml_signature_check CHECK ((octet_length(ml_signature) = 3309)),
    CONSTRAINT prekey_offers_record_check CHECK (((octet_length(record) >= 1) AND (octet_length(record) <= 32768))),
    CONSTRAINT prekey_offers_request_digest_check CHECK ((octet_length(request_digest) = 32)),
    CONSTRAINT prekey_offers_pkey PRIMARY KEY (id),
    CONSTRAINT prekey_offers_owner_device_fkey FOREIGN KEY (owner_device) REFERENCES public.devices(id),
    CONSTRAINT prekey_offers_recipient_device_fkey FOREIGN KEY (recipient_device) REFERENCES public.devices(id)
);

CREATE TABLE public.profile_receipts (
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    kind text NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT profile_receipts_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT profile_receipts_request_digest_check CHECK ((octet_length(request_digest) = 32)),
    CONSTRAINT profile_receipts_pkey PRIMARY KEY (identity_id, device_id, operation_id),
    CONSTRAINT profile_receipts_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT profile_receipts_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.profiles (
    identity_id bytea NOT NULL,
    kind text NOT NULL,
    revision bigint NOT NULL,
    device_id bytea NOT NULL,
    listed boolean NOT NULL,
    username text NOT NULL,
    display_name text NOT NULL,
    bio text NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    CONSTRAINT profiles_kind_check CHECK ((kind = ANY (ARRAY['profile.publish'::text, 'profile.private'::text]))),
    CONSTRAINT profiles_revision_check CHECK ((revision > 0)),
    CONSTRAINT profiles_pkey PRIMARY KEY (identity_id, kind),
    CONSTRAINT profiles_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT profiles_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.protected_role_metadata (
    scope_id bytea NOT NULL,
    kind smallint NOT NULL,
    revision bigint NOT NULL,
    metadata bytea,
    position bigint NOT NULL,
    permissions bigint NOT NULL,
    CONSTRAINT protected_role_metadata_kind_check CHECK ((kind = ANY (ARRAY[1, 5]))),
    CONSTRAINT protected_role_metadata_metadata_check CHECK (((octet_length(metadata) >= 1) AND (octet_length(metadata) <= 65536))),
    CONSTRAINT protected_role_metadata_revision_check CHECK ((revision >= 0)),
    CONSTRAINT protected_role_metadata_pkey PRIMARY KEY (scope_id, kind),
    CONSTRAINT protected_role_metadata_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.punishment_templates (
    root_id bytea NOT NULL,
    template_id bytea NOT NULL,
    version bigint NOT NULL,
    operation_id bytea NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    CONSTRAINT punishment_templates_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT punishment_templates_template_id_check CHECK ((octet_length(template_id) = 32)),
    CONSTRAINT punishment_templates_version_check CHECK (((version >= 1) AND (version <= 256))),
    CONSTRAINT punishment_templates_pkey PRIMARY KEY (root_id, template_id, version),
    CONSTRAINT punishment_templates_root_id_operation_id_key UNIQUE (root_id, operation_id),
    CONSTRAINT punishment_templates_root_id_fkey FOREIGN KEY (root_id) REFERENCES public.scopes(id) ON DELETE CASCADE
);

-- Durable moderator-only template delivery. No private keys or plaintext.
CREATE TABLE public.template_destinations (
    device_id bytea PRIMARY KEY REFERENCES public.devices(id) ON DELETE CASCADE,
    record bytea NOT NULL, ed_signature bytea NOT NULL, ml_signature bytea NOT NULL
);
CREATE TABLE public.punishment_template_keys (
    root_id bytea NOT NULL, template_id bytea NOT NULL, version bigint NOT NULL,
    device_id bytea NOT NULL REFERENCES public.devices(id) ON DELETE CASCADE,
    record bytea, ed_signature bytea, ml_signature bytea,
    PRIMARY KEY(root_id,template_id,version,device_id),
    FOREIGN KEY(root_id,template_id,version) REFERENCES public.punishment_templates(root_id,template_id,version) ON DELETE CASCADE,
    CHECK ((record IS NULL AND ed_signature IS NULL AND ml_signature IS NULL) OR (record IS NOT NULL AND ed_signature IS NOT NULL AND ml_signature IS NOT NULL))
);

CREATE TABLE public.read_states (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    revision bigint NOT NULL,
    delivered bigint NOT NULL,
    read_sequence bigint NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    CONSTRAINT read_states_check CHECK (((read_sequence >= 0) AND (read_sequence <= delivered))),
    CONSTRAINT read_states_revision_check CHECK ((revision > 0)),
    CONSTRAINT read_states_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT read_states_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT read_states_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.remote_sessions (
    token_hash bytea NOT NULL,
    device_id bytea NOT NULL,
    expires_at bigint NOT NULL,
    CONSTRAINT remote_sessions_token_hash_check CHECK ((octet_length(token_hash) = 32)),
    CONSTRAINT remote_sessions_pkey PRIMARY KEY (token_hash),
    CONSTRAINT remote_sessions_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id)
);

CREATE TABLE public.report_cases (
    id bytea NOT NULL,
    discussion_scope_id bytea UNIQUE REFERENCES public.scopes(id),
    root_id bytea NOT NULL,
    reporter bytea NOT NULL,
    subject bytea,
    subject_identity bytea,
    subject_device bytea,
    head bigint DEFAULT 0 NOT NULL,
    state smallint DEFAULT 0 NOT NULL,
    appeal smallint DEFAULT 0 NOT NULL,
    content_key bytea,
    decision_report bytea,
    expected_images smallint DEFAULT 0 NOT NULL,
    appeal_target bigint,
    direct_action boolean DEFAULT false NOT NULL,
    CONSTRAINT report_cases_content_key_check CHECK (((content_key IS NULL) OR (octet_length(content_key) = 32))),
    CONSTRAINT report_cases_expected_images_check CHECK (((expected_images >= 0) AND (expected_images <= 4))),
    CONSTRAINT report_cases_pkey PRIMARY KEY (id),
    CONSTRAINT report_cases_decision_report_fkey FOREIGN KEY (decision_report) REFERENCES public.report_cases(id),
    CONSTRAINT report_cases_id_fkey FOREIGN KEY (id) REFERENCES public.scopes(id),
    CONSTRAINT report_cases_reporter_fkey FOREIGN KEY (reporter) REFERENCES public.accounts(id),
    CONSTRAINT report_cases_root_id_fkey FOREIGN KEY (root_id) REFERENCES public.scopes(id),
    CONSTRAINT report_cases_subject_fkey FOREIGN KEY (subject) REFERENCES public.accounts(id)
);

CREATE TABLE public.report_preparations (
    id bytea NOT NULL,
    root_id bytea NOT NULL,
    reporter bytea NOT NULL,
    reporter_device bytea NOT NULL,
    subject bytea NOT NULL,
    sources bytea[] NOT NULL,
    expires_at bigint NOT NULL,
    image_count smallint DEFAULT 0 NOT NULL,
    direct_action boolean DEFAULT false NOT NULL,
    CONSTRAINT report_preparations_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT report_preparations_image_count_check CHECK (((image_count >= 0) AND (image_count <= 4))),
    CONSTRAINT report_preparations_sources_check CHECK (((cardinality(sources) >= 1) AND (cardinality(sources) <= 9))),
    CONSTRAINT report_preparations_subject_check CHECK ((octet_length(subject) = ANY (ARRAY[0, 32]))),
    CONSTRAINT report_preparations_pkey PRIMARY KEY (id),
    CONSTRAINT report_preparations_reporter_device_fkey FOREIGN KEY (reporter_device) REFERENCES public.devices(id),
    CONSTRAINT report_preparations_reporter_fkey FOREIGN KEY (reporter) REFERENCES public.accounts(id),
    CONSTRAINT report_preparations_root_id_fkey FOREIGN KEY (root_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.report_usage (
    root_id bytea NOT NULL,
    open_cases bigint DEFAULT 0 NOT NULL,
    stored_bytes bigint DEFAULT 0 NOT NULL,
    moderation_revision bigint DEFAULT 1 NOT NULL,
    CONSTRAINT report_usage_pkey PRIMARY KEY (root_id),
    CONSTRAINT report_usage_root_id_fkey FOREIGN KEY (root_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.roles (
    scope_id bytea NOT NULL,
    id bytea NOT NULL,
    "position" bigint NOT NULL,
    permissions bigint NOT NULL,
    metadata bytea NOT NULL,
    revision bigint NOT NULL,
    CONSTRAINT roles_id_check CHECK ((octet_length(id) = 32)),
    CONSTRAINT roles_metadata_check CHECK (((octet_length(metadata) >= 1) AND (octet_length(metadata) <= 65536))),
    CONSTRAINT roles_permissions_check CHECK ((permissions >= 0)),
    CONSTRAINT roles_position_check CHECK ((("position" >= 0) AND ("position" < '4294967295'::bigint))),
    CONSTRAINT roles_revision_check CHECK ((revision > 0)),
    CONSTRAINT roles_pkey PRIMARY KEY (scope_id, id),
    CONSTRAINT roles_scope_id_position_key UNIQUE (scope_id, "position"),
    CONSTRAINT roles_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.social_events (
    actor bytea NOT NULL,
    device bytea NOT NULL,
    operation bytea NOT NULL,
    request_digest bytea NOT NULL,
    target bytea NOT NULL,
    kind text NOT NULL,
    revision bigint NOT NULL,
    state text NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    CONSTRAINT social_events_pkey PRIMARY KEY (actor, device, operation),
    CONSTRAINT social_events_actor_fkey FOREIGN KEY (actor) REFERENCES public.accounts(id),
    CONSTRAINT social_events_device_fkey FOREIGN KEY (device) REFERENCES public.devices(id),
    CONSTRAINT social_events_target_fkey FOREIGN KEY (target) REFERENCES public.accounts(id)
);

CREATE TABLE public.blob_chunks (
    blob_id bytea NOT NULL,
    chunk_index integer NOT NULL,
    ciphertext_hash bytea NOT NULL,
    CONSTRAINT blob_chunks_chunk_index_check CHECK (((chunk_index >= 0) AND (chunk_index <= 1600))),
    CONSTRAINT blob_chunks_ciphertext_hash_check CHECK ((octet_length(ciphertext_hash) = 32)),
    CONSTRAINT blob_chunks_pkey PRIMARY KEY (blob_id, chunk_index),
    CONSTRAINT blob_chunks_blob_id_fkey FOREIGN KEY (blob_id) REFERENCES public.blobs(id)
);

CREATE TABLE public.blob_references (
    blob_id bytea NOT NULL,
    sequence bigint NOT NULL,
    device_id bytea NOT NULL,
    active boolean DEFAULT true NOT NULL,
    CONSTRAINT blob_references_pkey PRIMARY KEY (blob_id, sequence),
    CONSTRAINT blob_references_blob_id_fkey FOREIGN KEY (blob_id) REFERENCES public.blobs(id),
    CONSTRAINT blob_references_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id)
);

CREATE TABLE public.bot_installations (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    installation_id bytea NOT NULL,
    permissions bigint NOT NULL,
    member_content boolean NOT NULL,
    expires_at bigint NOT NULL,
    proposal_sequence bigint NOT NULL,
    proposal_digest bytea NOT NULL,
    active boolean DEFAULT false NOT NULL,
    accepted_sequence bigint,
    role_position bigint NOT NULL,
    role_revision bigint DEFAULT 1 NOT NULL,
    CONSTRAINT bot_installations_installation_id_check CHECK ((octet_length(installation_id) = 32)),
    CONSTRAINT bot_installations_proposal_digest_check CHECK ((octet_length(proposal_digest) = 32)),
    CONSTRAINT bot_installations_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT bot_installations_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT bot_installations_scope_id_identity_id_fkey FOREIGN KEY (scope_id, identity_id) REFERENCES public.bot_identities(scope_id, identity_id),
    CONSTRAINT bot_installations_scope_id_proposal_sequence_fkey FOREIGN KEY (scope_id, proposal_sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.category_overwrites (
    scope_id bytea NOT NULL,
    group_id bytea NOT NULL,
    subject_kind smallint NOT NULL,
    subject_id bytea NOT NULL,
    allow_bits bigint NOT NULL,
    deny_bits bigint NOT NULL,
    CONSTRAINT category_overwrites_allow_bits_check CHECK ((allow_bits >= 0)),
    CONSTRAINT category_overwrites_check CHECK (((deny_bits >= 0) AND ((allow_bits & deny_bits) = 0))),
    CONSTRAINT category_overwrites_subject_id_check CHECK ((octet_length(subject_id) = 32)),
    CONSTRAINT category_overwrites_subject_kind_check CHECK (((subject_kind >= 0) AND (subject_kind <= 2))),
    CONSTRAINT category_overwrites_pkey PRIMARY KEY (scope_id, group_id, subject_kind, subject_id),
    CONSTRAINT category_overwrites_scope_id_group_id_fkey FOREIGN KEY (scope_id, group_id) REFERENCES public.channel_groups(scope_id, id)
);

CREATE TABLE public.community_catalog_assets (
    scope_id bytea CONSTRAINT community_emojis_scope_id_not_null NOT NULL,
    id bytea CONSTRAINT community_emojis_id_not_null NOT NULL,
    sequence bigint CONSTRAINT community_emojis_sequence_not_null NOT NULL,
    primary_file bytea CONSTRAINT community_emojis_image_id_not_null NOT NULL,
    secondary_file bytea,
    kind text DEFAULT 'emoji'::text NOT NULL,
    CONSTRAINT community_catalog_assets_kind_check CHECK ((kind = ANY (ARRAY['emoji'::text, 'soundbite'::text]))),
    CONSTRAINT community_emojis_id_check CHECK ((octet_length(id) = 14)),
    CONSTRAINT community_emojis_sequence_check CHECK ((sequence > 0)),
    CONSTRAINT community_catalog_assets_pkey PRIMARY KEY (scope_id, kind, id),
    CONSTRAINT community_emojis_image_id_fkey FOREIGN KEY (primary_file) REFERENCES public.blobs(id),
    CONSTRAINT community_emojis_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT community_emojis_still_id_fkey FOREIGN KEY (secondary_file) REFERENCES public.blobs(id)
);

CREATE TABLE public.community_invite_slugs (
    scope_id bytea NOT NULL,
    slug text NOT NULL,
    verifier bytea NOT NULL,
    public_seed bytea NOT NULL,
    CONSTRAINT community_invite_slugs_public_seed_check CHECK ((octet_length(public_seed) = 16)),
    CONSTRAINT community_invite_slugs_slug_check CHECK ((slug ~ '^[a-z0-9-]{3,32}$'::text)),
    CONSTRAINT community_invite_slugs_pkey PRIMARY KEY (scope_id),
    CONSTRAINT community_invite_slugs_slug_key UNIQUE (slug),
    CONSTRAINT community_invite_slugs_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT community_invite_slugs_scope_id_verifier_fkey FOREIGN KEY (scope_id, verifier) REFERENCES public.invitations(scope_id, verifier) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE public.community_offences (
    scope_id bytea NOT NULL,
    offence_id bytea NOT NULL,
    version bigint NOT NULL,
    sequence bigint NOT NULL,
    template_commitment bytea,
    CONSTRAINT community_offences_offence_id_check CHECK ((octet_length(offence_id) = 32)),
    CONSTRAINT community_offences_template_commitment_check CHECK ((octet_length(template_commitment) = 32)),
    CONSTRAINT community_offences_version_check CHECK (((version >= 1) AND (version <= 256))),
    CONSTRAINT community_offences_pkey PRIMARY KEY (scope_id, offence_id, version),
    CONSTRAINT community_offences_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id) ON DELETE CASCADE,
    CONSTRAINT community_offences_scope_id_sequence_fkey FOREIGN KEY (scope_id, sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.community_rules (
    scope_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    sequence bigint NOT NULL,
    key_epoch bigint NOT NULL,
    enabled boolean NOT NULL,
    CONSTRAINT community_rules_key_epoch_check CHECK ((key_epoch > 0)),
    CONSTRAINT community_rules_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT community_rules_sequence_check CHECK ((sequence > 0)),
    CONSTRAINT community_rules_pkey PRIMARY KEY (scope_id),
    CONSTRAINT community_rules_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT community_rules_scope_id_sequence_fkey FOREIGN KEY (scope_id, sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.content_objects (
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    author bytea NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    current_sequence bigint NOT NULL,
    deleted boolean DEFAULT false NOT NULL,
    parent_id bytea,
    pinned boolean DEFAULT false NOT NULL,
    pin_revision bigint DEFAULT 0 NOT NULL,
    pin_sequence bigint,
    CONSTRAINT content_objects_object_id_check CHECK ((octet_length(object_id) = 32)),
    CONSTRAINT content_objects_pkey PRIMARY KEY (scope_id, object_id),
    CONSTRAINT content_objects_author_fkey FOREIGN KEY (author) REFERENCES public.accounts(id),
    CONSTRAINT content_objects_scope_id_current_sequence_fkey FOREIGN KEY (scope_id, current_sequence) REFERENCES public.events(scope_id, sequence),
    CONSTRAINT content_objects_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT content_objects_scope_id_parent_id_fkey FOREIGN KEY (scope_id, parent_id) REFERENCES public.content_objects(scope_id, object_id),
    CONSTRAINT content_objects_scope_id_pin_sequence_fkey FOREIGN KEY (scope_id, pin_sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.join_requests (
    scope_id bytea NOT NULL,
    verifier bytea NOT NULL,
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    status text NOT NULL,
    CONSTRAINT join_requests_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT join_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'rejected'::text, 'withdrawn'::text]))),
    CONSTRAINT join_requests_pkey PRIMARY KEY (identity_id, device_id, operation_id),
    CONSTRAINT join_requests_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT join_requests_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT join_requests_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id),
    CONSTRAINT join_requests_scope_id_verifier_fkey FOREIGN KEY (scope_id, verifier) REFERENCES public.invitations(scope_id, verifier)
);

CREATE TABLE public.media_call_devices (
    call_id bytea NOT NULL,
    device_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    expires_at bigint NOT NULL,
    record bytea NOT NULL,
    ed bytea NOT NULL,
    ml bytea NOT NULL,
    CONSTRAINT media_call_devices_ed_check CHECK ((octet_length(ed) = 64)),
    CONSTRAINT media_call_devices_ml_check CHECK ((octet_length(ml) = 3309)),
    CONSTRAINT media_call_devices_record_check CHECK ((octet_length(record) <= 8192)),
    CONSTRAINT media_call_devices_pkey PRIMARY KEY (call_id, device_id),
    CONSTRAINT media_call_devices_call_id_fkey FOREIGN KEY (call_id) REFERENCES public.media_calls(id) ON DELETE CASCADE,
    CONSTRAINT media_call_devices_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT media_call_devices_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.media_call_receipts (
    call_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    digest bytea NOT NULL,
    generation bigint NOT NULL,
    expires_at bigint NOT NULL,
    retain_until bigint NOT NULL,
    CONSTRAINT media_call_receipts_digest_check CHECK ((octet_length(digest) = 32)),
    CONSTRAINT media_call_receipts_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT media_call_receipts_pkey PRIMARY KEY (call_id, operation_id),
    CONSTRAINT media_call_receipts_call_id_fkey FOREIGN KEY (call_id) REFERENCES public.media_calls(id) ON DELETE CASCADE
);

CREATE TABLE public.media_key_publications (
    call_id bytea NOT NULL,
    generation bigint NOT NULL,
    publisher bytea NOT NULL,
    roster_digest bytea NOT NULL,
    commitment bytea NOT NULL,
    record bytea NOT NULL,
    ed bytea NOT NULL,
    ml bytea NOT NULL,
    digest bytea NOT NULL,
    CONSTRAINT media_key_publications_commitment_check CHECK ((octet_length(commitment) = 32)),
    CONSTRAINT media_key_publications_digest_check CHECK ((octet_length(digest) = 32)),
    CONSTRAINT media_key_publications_ed_check CHECK ((octet_length(ed) = 64)),
    CONSTRAINT media_key_publications_generation_check CHECK ((generation > 0)),
    CONSTRAINT media_key_publications_ml_check CHECK ((octet_length(ml) = 3309)),
    CONSTRAINT media_key_publications_record_check CHECK ((octet_length(record) <= 16384)),
    CONSTRAINT media_key_publications_roster_digest_check CHECK ((octet_length(roster_digest) = 32)),
    CONSTRAINT media_key_publications_pkey PRIMARY KEY (call_id),
    CONSTRAINT media_key_publications_call_id_fkey FOREIGN KEY (call_id) REFERENCES public.media_calls(id) ON DELETE CASCADE,
    CONSTRAINT media_key_publications_publisher_fkey FOREIGN KEY (publisher) REFERENCES public.devices(id)
);

CREATE TABLE public.music_streams (
    call_id bytea NOT NULL,
    voice_call bytea NOT NULL,
    source_device bytea NOT NULL,
    installation_id bytea NOT NULL,
    CONSTRAINT music_streams_installation_id_check CHECK ((octet_length(installation_id) = 32)),
    CONSTRAINT music_streams_pkey PRIMARY KEY (call_id),
    CONSTRAINT music_streams_call_id_fkey FOREIGN KEY (call_id) REFERENCES public.media_calls(id) ON DELETE CASCADE,
    CONSTRAINT music_streams_source_device_fkey FOREIGN KEY (source_device) REFERENCES public.devices(id),
    CONSTRAINT music_streams_voice_call_fkey FOREIGN KEY (voice_call) REFERENCES public.media_calls(id) ON DELETE CASCADE
);

CREATE TABLE public.object_grants (
    scope_id bytea NOT NULL,
    source_sequence bigint NOT NULL,
    device_id bytea NOT NULL,
    grant_sequence bigint NOT NULL,
    source_epoch bigint NOT NULL,
    CONSTRAINT object_grants_source_epoch_check CHECK ((source_epoch > 0)),
    CONSTRAINT object_grants_pkey PRIMARY KEY (scope_id, source_sequence, device_id),
    CONSTRAINT object_grants_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT object_grants_scope_id_grant_sequence_fkey FOREIGN KEY (scope_id, grant_sequence) REFERENCES public.events(scope_id, sequence),
    CONSTRAINT object_grants_scope_id_source_sequence_fkey FOREIGN KEY (scope_id, source_sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.recipient_packages (
    scope_id bytea NOT NULL,
    device_id bytea NOT NULL,
    sequence bigint NOT NULL,
    key_epoch bigint NOT NULL,
    CONSTRAINT recipient_packages_key_epoch_check CHECK ((key_epoch > 0)),
    CONSTRAINT recipient_packages_pkey PRIMARY KEY (scope_id, device_id, key_epoch),
    CONSTRAINT recipient_packages_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT recipient_packages_scope_id_sequence_fkey FOREIGN KEY (scope_id, sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.report_grants (
    case_id bytea NOT NULL,
    sequence bigint NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    CONSTRAINT report_grants_pkey PRIMARY KEY (case_id, sequence),
    CONSTRAINT report_grants_case_id_fkey FOREIGN KEY (case_id) REFERENCES public.report_cases(id) ON DELETE CASCADE
);

CREATE TABLE public.report_images (
    case_id bytea NOT NULL,
    blob_id bytea NOT NULL,
    CONSTRAINT report_images_pkey PRIMARY KEY (case_id, blob_id),
    CONSTRAINT report_images_blob_id_fkey FOREIGN KEY (blob_id) REFERENCES public.blobs(id),
    CONSTRAINT report_images_case_id_fkey FOREIGN KEY (case_id) REFERENCES public.report_cases(id) ON DELETE CASCADE
);

CREATE TABLE public.report_packets (
    case_id bytea NOT NULL,
    sequence bigint NOT NULL,
    section smallint NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    key_commitment bytea NOT NULL,
    acknowledged boolean DEFAULT false NOT NULL,
    reversed_by bigint,
    reverses bigint,
    acknowledged_at timestamp with time zone,
    CONSTRAINT report_packets_key_commitment_check CHECK ((octet_length(key_commitment) = 32)),
    CONSTRAINT report_packets_case_id_key_commitment_key UNIQUE (case_id, key_commitment),
    CONSTRAINT report_packets_pkey PRIMARY KEY (case_id, sequence),
    CONSTRAINT report_packets_case_id_fkey FOREIGN KEY (case_id) REFERENCES public.report_cases(id) ON DELETE CASCADE,
    CONSTRAINT report_packets_case_id_reversed_by_fkey FOREIGN KEY (case_id, reversed_by) REFERENCES public.report_packets(case_id, sequence),
    CONSTRAINT report_packets_case_id_reverses_fkey FOREIGN KEY (case_id, reverses) REFERENCES public.report_packets(case_id, sequence)
);

CREATE TABLE public.report_preparation_readers (
    preparation_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    CONSTRAINT report_preparation_readers_pkey PRIMARY KEY (preparation_id, device_id),
    CONSTRAINT report_preparation_readers_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id),
    CONSTRAINT report_preparation_readers_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT report_preparation_readers_preparation_id_fkey FOREIGN KEY (preparation_id) REFERENCES public.report_preparations(id) ON DELETE CASCADE
);

CREATE TABLE public.report_readers (
    case_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    CONSTRAINT report_readers_pkey PRIMARY KEY (case_id, identity_id),
    CONSTRAINT report_readers_case_id_fkey FOREIGN KEY (case_id) REFERENCES public.report_cases(id) ON DELETE CASCADE,
    CONSTRAINT report_readers_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id)
);

CREATE TABLE public.report_receipts (
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    case_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    sequence bigint NOT NULL,
    CONSTRAINT report_receipts_pkey PRIMARY KEY (identity_id, device_id, operation_id),
    CONSTRAINT report_receipts_case_id_fkey FOREIGN KEY (case_id) REFERENCES public.report_cases(id) ON DELETE CASCADE
);

CREATE TABLE public.report_sources (
    case_id bytea NOT NULL,
    ordinal smallint NOT NULL,
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    object_revision bigint NOT NULL,
    source_digest bytea NOT NULL,
    source_kind smallint DEFAULT 0 NOT NULL,
    attachment_id bytea,
    CONSTRAINT report_sources_attachment_id_check CHECK ((octet_length(attachment_id) = 32)),
    CONSTRAINT report_sources_check CHECK (((source_kind = 1) = (attachment_id IS NOT NULL))),
    CONSTRAINT report_sources_source_kind_check CHECK ((source_kind = ANY (ARRAY[0, 1, 2, 3]))),
    CONSTRAINT report_sources_pkey PRIMARY KEY (case_id, ordinal),
    CONSTRAINT report_sources_case_id_fkey FOREIGN KEY (case_id) REFERENCES public.report_cases(id) ON DELETE CASCADE,
    CONSTRAINT report_sources_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.role_assignments (
    scope_id bytea NOT NULL,
    role_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    granted_sequence bigint DEFAULT 0 NOT NULL,
    CONSTRAINT role_assignments_granted_sequence_check CHECK ((granted_sequence >= 0)),
    CONSTRAINT role_assignments_pkey PRIMARY KEY (scope_id, role_id, identity_id),
    CONSTRAINT role_assignments_scope_id_identity_id_fkey FOREIGN KEY (scope_id, identity_id) REFERENCES public.memberships(scope_id, identity_id),
    CONSTRAINT role_assignments_scope_id_role_id_fkey FOREIGN KEY (scope_id, role_id) REFERENCES public.roles(scope_id, id)
);

CREATE TABLE public.state_receipts (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    request_digest bytea NOT NULL,
    revision bigint NOT NULL,
    delivered bigint NOT NULL,
    read_sequence bigint NOT NULL,
    CONSTRAINT state_receipts_pkey PRIMARY KEY (scope_id, identity_id, operation_id),
    CONSTRAINT state_receipts_scope_id_identity_id_fkey FOREIGN KEY (scope_id, identity_id) REFERENCES public.read_states(scope_id, identity_id) ON DELETE CASCADE
);

CREATE TABLE public.bot_catalogs (
    scope_id bytea NOT NULL,
    bot_id bytea NOT NULL,
    device_id bytea NOT NULL,
    installation_id bytea NOT NULL,
    revision bigint NOT NULL,
    record bytea NOT NULL,
    ed_signature bytea NOT NULL,
    ml_signature bytea NOT NULL,
    community_readable boolean DEFAULT false NOT NULL,
    CONSTRAINT bot_catalogs_pkey PRIMARY KEY (scope_id, bot_id),
    CONSTRAINT bot_catalogs_scope_id_bot_id_fkey FOREIGN KEY (scope_id, bot_id) REFERENCES public.bot_installations(scope_id, identity_id)
);

CREATE TABLE public.bot_controls (
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    object_revision bigint NOT NULL,
    action_id bytea NOT NULL,
    permissions bigint NOT NULL,
    installation_id bytea NOT NULL,
    bot_device bytea NOT NULL,
    sequence bigint NOT NULL,
    CONSTRAINT bot_controls_pkey PRIMARY KEY (scope_id, object_id, object_revision, action_id),
    CONSTRAINT bot_controls_scope_id_object_id_fkey FOREIGN KEY (scope_id, object_id) REFERENCES public.content_objects(scope_id, object_id)
);

CREATE TABLE public.case_attachment_hides (
    case_id bytea NOT NULL,
    sequence bigint NOT NULL,
    scope_id bytea NOT NULL,
    blob_id bytea NOT NULL,
    CONSTRAINT case_attachment_hides_pkey PRIMARY KEY (case_id, sequence),
    CONSTRAINT case_attachment_hides_blob_id_fkey FOREIGN KEY (blob_id) REFERENCES public.blobs(id),
    CONSTRAINT case_attachment_hides_case_id_sequence_fkey FOREIGN KEY (case_id, sequence) REFERENCES public.report_packets(case_id, sequence) ON DELETE CASCADE,
    CONSTRAINT case_attachment_hides_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

CREATE TABLE public.case_post_hides (
    case_id bytea NOT NULL,
    sequence bigint NOT NULL,
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    CONSTRAINT case_post_hides_pkey PRIMARY KEY (case_id, sequence),
    CONSTRAINT case_post_hides_case_id_sequence_fkey FOREIGN KEY (case_id, sequence) REFERENCES public.report_packets(case_id, sequence) ON DELETE CASCADE,
    CONSTRAINT case_post_hides_scope_id_object_id_fkey FOREIGN KEY (scope_id, object_id) REFERENCES public.content_objects(scope_id, object_id)
);

CREATE TABLE public.case_removals (
    case_id bytea NOT NULL,
    sequence bigint NOT NULL,
    removal_receipt jsonb NOT NULL,
    CONSTRAINT case_removals_pkey PRIMARY KEY (case_id, sequence),
    CONSTRAINT case_removals_case_id_sequence_fkey FOREIGN KEY (case_id, sequence) REFERENCES public.report_packets(case_id, sequence)
);

CREATE TABLE public.community_rules_acceptances (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    CONSTRAINT community_rules_acceptances_operation_id_check CHECK ((octet_length(operation_id) = 32)),
    CONSTRAINT community_rules_acceptances_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT community_rules_acceptances_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT community_rules_acceptances_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.community_rules(scope_id) ON DELETE CASCADE
);

CREATE TABLE public.forward_sources (
    token bytea NOT NULL,
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    source_sequence bigint NOT NULL,
    origin_digest bytea NOT NULL,
    content_digest bytea NOT NULL,
    author bytea NOT NULL,
    CONSTRAINT forward_sources_content_digest_check CHECK ((octet_length(content_digest) = 32)),
    CONSTRAINT forward_sources_origin_digest_check CHECK ((octet_length(origin_digest) = 32)),
    CONSTRAINT forward_sources_token_check CHECK ((octet_length(token) = 32)),
    CONSTRAINT forward_sources_pkey PRIMARY KEY (token),
    CONSTRAINT forward_sources_scope_id_object_id_fkey FOREIGN KEY (scope_id, object_id) REFERENCES public.content_objects(scope_id, object_id)
);

CREATE TABLE public.media_key_packages (
    call_id bytea NOT NULL,
    device_id bytea NOT NULL,
    package bytea NOT NULL,
    CONSTRAINT media_key_packages_package_check CHECK (((octet_length(package) > 0) AND (octet_length(package) <= 16384))),
    CONSTRAINT media_key_packages_pkey PRIMARY KEY (call_id, device_id),
    CONSTRAINT media_key_packages_call_id_fkey FOREIGN KEY (call_id) REFERENCES public.media_key_publications(call_id) ON DELETE CASCADE,
    CONSTRAINT media_key_packages_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id)
);

CREATE TABLE public.object_versions (
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    sequence bigint NOT NULL,
    CONSTRAINT object_versions_pkey PRIMARY KEY (scope_id, object_id, sequence),
    CONSTRAINT object_versions_scope_id_object_id_fkey FOREIGN KEY (scope_id, object_id) REFERENCES public.content_objects(scope_id, object_id),
    CONSTRAINT object_versions_scope_id_sequence_fkey FOREIGN KEY (scope_id, sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.reaction_events (
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    actor bytea NOT NULL,
    tag bytea NOT NULL,
    sequence bigint NOT NULL,
    CONSTRAINT reaction_events_pkey PRIMARY KEY (scope_id, sequence),
    CONSTRAINT reaction_events_scope_id_object_id_fkey FOREIGN KEY (scope_id, object_id) REFERENCES public.content_objects(scope_id, object_id)
);

CREATE TABLE public.reactions (
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    actor bytea NOT NULL,
    tag bytea NOT NULL,
    revision bigint NOT NULL,
    active boolean NOT NULL,
    sequence bigint NOT NULL,
    CONSTRAINT reactions_tag_check CHECK ((octet_length(tag) = 32)),
    CONSTRAINT reactions_pkey PRIMARY KEY (scope_id, object_id, actor, tag),
    CONSTRAINT reactions_actor_fkey FOREIGN KEY (actor) REFERENCES public.accounts(id),
    CONSTRAINT reactions_scope_id_object_id_fkey FOREIGN KEY (scope_id, object_id) REFERENCES public.content_objects(scope_id, object_id),
    CONSTRAINT reactions_scope_id_sequence_fkey FOREIGN KEY (scope_id, sequence) REFERENCES public.events(scope_id, sequence)
);

CREATE TABLE public.report_capsules (
    case_id bytea NOT NULL,
    sequence bigint NOT NULL,
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    capsule bytea NOT NULL,
    grant_sequence bigint,
    CONSTRAINT report_capsules_pkey PRIMARY KEY (case_id, sequence, device_id),
    CONSTRAINT report_capsules_case_id_grant_sequence_fkey FOREIGN KEY (case_id, grant_sequence) REFERENCES public.report_grants(case_id, sequence) ON DELETE CASCADE,
    CONSTRAINT report_capsules_case_id_sequence_fkey FOREIGN KEY (case_id, sequence) REFERENCES public.report_packets(case_id, sequence) ON DELETE CASCADE
);

CREATE TABLE public.report_restrictions (
    case_id bytea NOT NULL,
    sequence bigint NOT NULL,
    root_id bytea NOT NULL,
    subject bytea NOT NULL,
    channel_id bytea,
    denied bigint NOT NULL,
    expires_at timestamp with time zone,
    reversed_at timestamp with time zone,
    CONSTRAINT report_restrictions_denied_check CHECK ((denied > 0)),
    CONSTRAINT report_restrictions_pkey PRIMARY KEY (case_id, sequence),
    CONSTRAINT report_restrictions_case_id_sequence_fkey FOREIGN KEY (case_id, sequence) REFERENCES public.report_packets(case_id, sequence) ON DELETE CASCADE,
    CONSTRAINT report_restrictions_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES public.scopes(id),
    CONSTRAINT report_restrictions_root_id_fkey FOREIGN KEY (root_id) REFERENCES public.scopes(id),
    CONSTRAINT report_restrictions_subject_fkey FOREIGN KEY (subject) REFERENCES public.accounts(id)
);

CREATE TABLE public.bot_catalog_keys (
    scope_id bytea NOT NULL,
    bot_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    device_id bytea NOT NULL,
    capsule bytea NOT NULL,
    CONSTRAINT bot_catalog_keys_pkey PRIMARY KEY (scope_id, bot_id, device_id),
    CONSTRAINT bot_catalog_keys_scope_id_bot_id_fkey FOREIGN KEY (scope_id, bot_id) REFERENCES public.bot_catalogs(scope_id, bot_id)
);

CREATE TABLE public.bot_definitions (
    scope_id bytea NOT NULL,
    bot_id bytea NOT NULL,
    command_id bytea NOT NULL,
    permissions bigint NOT NULL,
    CONSTRAINT bot_definitions_command_id_check CHECK ((octet_length(command_id) = 32)),
    CONSTRAINT bot_definitions_pkey PRIMARY KEY (scope_id, bot_id, command_id),
    CONSTRAINT bot_definitions_scope_id_bot_id_fkey FOREIGN KEY (scope_id, bot_id) REFERENCES public.bot_catalogs(scope_id, bot_id)
);

CREATE TABLE public.member_moderation (
    scope_id bytea NOT NULL,
    identity_id bytea NOT NULL,
    banned boolean NOT NULL,
    removal_case bytea,
    removal_sequence bigint,
    CONSTRAINT member_moderation_pkey PRIMARY KEY (scope_id, identity_id),
    CONSTRAINT member_moderation_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES public.accounts(id),
    CONSTRAINT member_moderation_removal_case_removal_sequence_fkey FOREIGN KEY (removal_case, removal_sequence) REFERENCES public.case_removals(case_id, sequence) MATCH FULL,
    CONSTRAINT member_moderation_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES public.scopes(id)
);

-- These foreign keys close cycles: scopes <-> blobs and report_cases <-> report_packets.
-- Both tables must exist before their mutual references can be completed.

ALTER TABLE public.report_cases
    ADD CONSTRAINT report_cases_id_appeal_target_fkey FOREIGN KEY (id, appeal_target) REFERENCES public.report_packets(case_id, sequence);

ALTER TABLE public.scopes
    ADD CONSTRAINT scopes_banner_id_fkey FOREIGN KEY (banner_id) REFERENCES public.blobs(id),
    ADD CONSTRAINT scopes_banner_still_id_fkey FOREIGN KEY (banner_still_id) REFERENCES public.blobs(id),
    ADD CONSTRAINT scopes_icon_id_fkey FOREIGN KEY (icon_id) REFERENCES public.blobs(id),
    ADD CONSTRAINT scopes_icon_still_id_fkey FOREIGN KEY (icon_still_id) REFERENCES public.blobs(id);

CREATE FUNCTION public.advance_attachment_visibility() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE scopes SET visibility_revision=visibility_revision+1 WHERE id=COALESCE(NEW.scope_id,OLD.scope_id);
    RETURN NULL;
END;
$$;

CREATE FUNCTION public.insights_member_change() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    membership memberships;
BEGIN
    IF TG_OP = 'DELETE' THEN membership := OLD; ELSE membership := NEW; END IF;
    INSERT INTO insights_membership(community,actor,joined)
        SELECT id, membership.identity_id, TG_OP = 'INSERT'
        FROM scopes WHERE id=membership.scope_id AND parent_id IS NULL AND kind='community' AND NOT deleted;
    RETURN NULL;
END;
$$;

CREATE FUNCTION public.revisit_restored_history() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM case_post_hides WHERE scope_id=OLD.scope_id AND object_id=OLD.object_id) THEN
        UPDATE history_requests SET through_sequence=first_source.sequence-1
        FROM (SELECT min(sequence) AS sequence FROM object_versions
              WHERE scope_id=OLD.scope_id AND object_id=OLD.object_id) AS first_source
        WHERE scope_id=OLD.scope_id AND through_sequence>=first_source.sequence;
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION public.wake_changed_authority() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_TABLE_NAME = 'channel_audience' AND TG_OP = 'INSERT' THEN
        -- Command creation sends its own addressed notification after admitting
        -- the two endpoints. A reconnect here discards that notification.
        IF EXISTS (SELECT 1 FROM scopes WHERE id = NEW.scope_id AND kind = 'bot_private') THEN
            RETURN NULL;
        END IF;
    END IF;
    PERFORM pg_notify('pulchra_authority_change', encode(COALESCE(NEW.identity_id, OLD.identity_id), 'hex'));
    RETURN NULL;
END $$;

CREATE FUNCTION public.wake_inbox_authority() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE recipient_id bytea;
BEGIN
  IF TG_TABLE_NAME='devices' THEN
    FOR recipient_id IN SELECT DISTINCT recipient FROM account_notifications WHERE device=NEW.id LOOP
      PERFORM pg_notify('pulchra_inbox_change',encode(recipient_id,'hex'));
    END LOOP;
  ELSE
    FOR recipient_id IN SELECT DISTINCT recipient FROM account_notifications WHERE actor=NEW.id LOOP
      PERFORM pg_notify('pulchra_inbox_change',encode(recipient_id,'hex'));
    END LOOP;
  END IF;
  RETURN NULL;
END $$;

CREATE FUNCTION public.wake_inbox_edge() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
  edge social_edges;
BEGIN
  IF TG_OP='DELETE' THEN edge:=OLD; ELSE edge:=NEW; END IF;
  IF TG_OP='UPDATE' AND NEW.state=OLD.state THEN RETURN NULL; END IF;
  PERFORM pg_notify('pulchra_inbox_change',encode(edge.target,'hex'))
    WHERE EXISTS (SELECT 1 FROM account_notifications WHERE recipient=edge.target AND actor=edge.actor);
  IF edge.kind='block' THEN
    PERFORM pg_notify('pulchra_inbox_change',encode(edge.actor,'hex'))
      WHERE EXISTS (SELECT 1 FROM account_notifications WHERE recipient=edge.actor AND actor=edge.target);
  END IF;
  RETURN NULL;
END $$;

CREATE FUNCTION public.wake_inbox_insert() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  PERFORM pg_notify('pulchra_inbox_change', encode(NEW.recipient,'hex'));
  RETURN NULL;
END $$;

CREATE FUNCTION public.wake_scope_readers() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    PERFORM pg_notify('pulchra_scope_change', encode(NEW.scope_id, 'hex'));
    RETURN NULL;
END $$;




CREATE VIEW public.hidden_post_versions AS
 SELECT DISTINCT v.scope_id,
    v.sequence,
    v.object_id
   FROM (public.object_versions v
     JOIN public.case_post_hides h USING (scope_id, object_id));

CREATE VIEW public.hidden_content_files AS
 SELECT case_attachment_hides.scope_id,
    case_attachment_hides.blob_id
   FROM public.case_attachment_hides
UNION
 SELECT v.scope_id,
    b.id AS blob_id
   FROM ((public.hidden_post_versions v
     JOIN public.blob_references r ON ((r.sequence = v.sequence)))
     JOIN public.blobs b ON (((b.id = r.blob_id) AND (b.scope_id = v.scope_id))));

CREATE VIEW public.hidden_content_sequences AS
 SELECT hidden_post_versions.scope_id,
    hidden_post_versions.sequence,
    hidden_post_versions.object_id
   FROM public.hidden_post_versions
UNION ALL
 SELECT g.scope_id,
    g.grant_sequence AS sequence,
    v.object_id
   FROM (public.object_grants g
     JOIN public.hidden_post_versions v ON (((v.scope_id = g.scope_id) AND (v.sequence = g.source_sequence))));

CREATE INDEX anonymous_author_scope ON public.anonymous_identities USING btree (author_id, scope_id);

CREATE INDEX auth_challenge_expiry ON public.auth_challenges USING btree (expires_at);

CREATE INDEX blobs_cleanup ON public.blobs USING btree (state, created_at, id) WHERE (NOT reclaimed);

CREATE INDEX blobs_owner ON public.blobs USING btree (owner_device, state);

CREATE INDEX blobs_scope ON public.blobs USING btree (scope_id, id);

CREATE INDEX bot_invocations_invoker ON public.bot_invocations USING btree (root_scope, invoker_id, expires_at) WHERE (reply_object IS NULL);

CREATE INDEX bot_invocations_pending ON public.bot_invocations USING btree (root_scope, bot_id, expires_at) WHERE (reply_object IS NULL);

CREATE INDEX case_attachment_hides_by_blob ON public.case_attachment_hides USING btree (blob_id);

CREATE INDEX case_attachment_hides_by_scope ON public.case_attachment_hides USING btree (scope_id, blob_id);

CREATE INDEX channel_group_children ON public.scopes USING btree (parent_id, channel_group_id) WHERE (NOT deleted);

CREATE INDEX community_audit_page ON public.community_audit USING btree (community, ordinal DESC);

CREATE INDEX community_emojis_image ON public.community_catalog_assets USING btree (primary_file);

CREATE INDEX community_emojis_still ON public.community_catalog_assets USING btree (secondary_file) WHERE (secondary_file IS NOT NULL);

CREATE INDEX community_listings_search ON public.community_listings USING gin (lower(((name || ' '::text) || description)) public.gin_trgm_ops) WHERE listed;

CREATE INDEX content_objects_member_activity ON public.content_objects USING btree (author, scope_id) WHERE (NOT deleted);

CREATE INDEX content_pins ON public.content_objects USING btree (scope_id, object_id) WHERE (pinned AND (NOT deleted));

CREATE INDEX conversation_requests_recipient ON public.conversation_requests USING btree (recipient_device, id);

CREATE INDEX conversation_requests_sender ON public.conversation_requests USING btree (sender_device, id);

CREATE INDEX devices_account ON public.devices USING btree (identity_id);

CREATE INDEX forward_sources_scope ON public.forward_sources USING btree (scope_id);

CREATE INDEX hidden_post_scope ON public.case_post_hides USING btree (scope_id, object_id);

CREATE UNIQUE INDEX history_requests_device_cursor ON public.history_requests USING btree (device_id, sync_cursor);

CREATE INDEX inbox_source_account ON public.account_notifications USING btree (actor, recipient);

CREATE INDEX inbox_source_device ON public.account_notifications USING btree (device, recipient);

CREATE INDEX insights_interactions_expiry ON public.insights_interactions USING btree (day);

CREATE INDEX insights_intervals_expiry ON public.insights_intervals USING btree (day);

CREATE INDEX insights_intervals_page ON public.insights_intervals USING btree (scope_id, ordinal);

CREATE INDEX insights_membership_expiry ON public.insights_membership USING btree (occurred_at);

CREATE INDEX insights_membership_period ON public.insights_membership USING btree (community, occurred_at);

CREATE INDEX join_requests_scope ON public.join_requests USING btree (scope_id, status);

CREATE INDEX live_channel_groups ON public.channel_groups USING btree (scope_id, id) WHERE (NOT deleted);

CREATE INDEX live_prekeys_for_recipient ON public.prekey_offers USING btree (recipient_device, expires_at, owner_device) WHERE (record IS NOT NULL);

CREATE INDEX media_calls_scope ON public.media_calls USING btree (scope_id);

CREATE INDEX memberships_identity ON public.memberships USING btree (identity_id, scope_id);

CREATE INDEX object_grants_device ON public.object_grants USING btree (scope_id, device_id, source_sequence);

CREATE UNIQUE INDEX one_scope_owner ON public.memberships USING btree (scope_id) WHERE (role = 'owner'::text);

CREATE INDEX pending_named_channels ON public.channel_overwrites USING btree (subject_id, scope_id) WHERE ((subject_kind = 2) AND pending_view);

CREATE INDEX posts_owner_page ON public.scopes USING btree (owner_identity, id) WHERE ((kind = 'post'::text) AND (NOT deleted));

CREATE INDEX prekey_offers_live_owner ON public.prekey_offers USING btree (owner_device, expires_at) WHERE (record IS NOT NULL);

CREATE INDEX prekey_offers_owner ON public.prekey_offers USING btree (owner_device);

CREATE INDEX prekey_offers_recent_owner ON public.prekey_offers USING btree (owner_device, issued_at);

CREATE UNIQUE INDEX profile_chat_owner ON public.scopes USING btree (owner_identity) WHERE ((kind = 'profile'::text) AND (NOT deleted));

CREATE INDEX profiles_search ON public.profiles USING gin (lower(((username || ' '::text) || display_name)) public.gin_trgm_ops) WHERE ((kind = 'profile.publish'::text) AND listed);

CREATE UNIQUE INDEX profiles_username ON public.profiles USING btree (username) WHERE ((kind = 'profile.publish'::text) AND listed);

CREATE UNIQUE INDEX punishment_template_commitments ON public.punishment_templates USING btree (root_id, sha256((template_id || int8send(version))));

CREATE INDEX reaction_history ON public.reaction_events USING btree (scope_id, object_id, actor, tag, sequence);

CREATE INDEX reactions_anonymous_page ON public.reactions USING btree (scope_id, object_id, tag);

CREATE INDEX reactions_member_activity ON public.reactions USING btree (actor, scope_id) WHERE active;

CREATE INDEX read_states_identity ON public.read_states USING btree (identity_id);

CREATE INDEX remote_session_device ON public.remote_sessions USING btree (device_id);

CREATE INDEX remote_session_expiry ON public.remote_sessions USING btree (expires_at);

CREATE INDEX report_cases_content ON public.report_cases USING btree (root_id, content_key);

CREATE INDEX report_cases_root ON public.report_cases USING btree (root_id, id);

CREATE INDEX report_packets_section ON public.report_packets USING btree (case_id, section, sequence);

CREATE INDEX report_preparation_recipient ON public.report_preparation_readers USING btree (device_id, preparation_id);

CREATE INDEX report_preparations_expiry ON public.report_preparations USING btree (expires_at);

CREATE INDEX report_restrictions_active ON public.report_restrictions USING btree (root_id, subject, channel_id) WHERE (reversed_at IS NULL);

CREATE INDEX role_assignments_member ON public.role_assignments USING btree (scope_id, identity_id);

CREATE INDEX scopes_banner_active ON public.scopes USING btree (banner_id) WHERE ((NOT deleted) AND (banner_id IS NOT NULL));

CREATE INDEX scopes_banner_still_active ON public.scopes USING btree (banner_still_id) WHERE ((NOT deleted) AND (banner_still_id IS NOT NULL));

CREATE INDEX scopes_icon_active ON public.scopes USING btree (icon_id) WHERE ((NOT deleted) AND (icon_id IS NOT NULL));

CREATE INDEX scopes_icon_still_active ON public.scopes USING btree (icon_still_id) WHERE ((NOT deleted) AND (icon_still_id IS NOT NULL));

CREATE INDEX scopes_parent ON public.scopes USING btree (parent_id, id);

CREATE INDEX scopes_synced_children ON public.scopes USING btree (parent_id, channel_group_id) WHERE (category_synced AND (NOT deleted));

CREATE INDEX social_incoming ON public.social_edges USING btree (target, kind, state, actor);

CREATE INDEX state_receipt_window ON public.state_receipts USING btree (scope_id, identity_id, revision);

CREATE TRIGGER attachment_visibility_changed AFTER INSERT OR DELETE ON public.case_attachment_hides FOR EACH ROW EXECUTE FUNCTION public.advance_attachment_visibility();

CREATE TRIGGER inbox_account_visibility AFTER UPDATE OF active ON public.accounts FOR EACH ROW WHEN ((new.active IS DISTINCT FROM old.active)) EXECUTE FUNCTION public.wake_inbox_authority();

CREATE TRIGGER inbox_device_visibility AFTER UPDATE OF active ON public.devices FOR EACH ROW WHEN ((new.active IS DISTINCT FROM old.active)) EXECUTE FUNCTION public.wake_inbox_authority();

CREATE TRIGGER inbox_insert AFTER INSERT ON public.account_notifications FOR EACH ROW EXECUTE FUNCTION public.wake_inbox_insert();

CREATE TRIGGER inbox_visibility AFTER INSERT OR DELETE OR UPDATE OF state ON public.social_edges FOR EACH ROW EXECUTE FUNCTION public.wake_inbox_edge();

CREATE TRIGGER insights_membership_change AFTER INSERT OR DELETE ON public.memberships FOR EACH ROW EXECUTE FUNCTION public.insights_member_change();

CREATE TRIGGER post_visibility_changed AFTER INSERT OR DELETE ON public.case_post_hides FOR EACH ROW EXECUTE FUNCTION public.advance_attachment_visibility();

CREATE TRIGGER restored_history AFTER DELETE ON public.case_post_hides FOR EACH ROW EXECUTE FUNCTION public.revisit_restored_history();

CREATE TRIGGER wake_audience_change AFTER INSERT OR DELETE ON public.channel_audience FOR EACH ROW EXECUTE FUNCTION public.wake_changed_authority();

CREATE TRIGGER wake_membership_change AFTER INSERT OR DELETE OR UPDATE ON public.memberships FOR EACH ROW EXECUTE FUNCTION public.wake_changed_authority();

CREATE TRIGGER wake_role_assignment_change AFTER INSERT OR DELETE ON public.role_assignments FOR EACH ROW EXECUTE FUNCTION public.wake_changed_authority();

CREATE TRIGGER wake_scope_readers AFTER INSERT ON public.events FOR EACH ROW EXECUTE FUNCTION public.wake_scope_readers();

-- Start the analytics coverage window for this installation.
INSERT INTO public.insights_coverage(singleton) VALUES (true);
