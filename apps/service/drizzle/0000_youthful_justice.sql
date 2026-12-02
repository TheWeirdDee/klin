CREATE TABLE `action_signatures` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`fleet` text NOT NULL,
	`kind` text NOT NULL,
	`subject` text NOT NULL,
	`set_version` integer NOT NULL,
	`member_idx` integer NOT NULL,
	`address` text NOT NULL,
	`mldsa_sig` blob NOT NULL,
	`data` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `action_sig_unique` ON `action_signatures` (`fleet`,`kind`,`subject`,`set_version`,`member_idx`);--> statement-breakpoint
CREATE TABLE `approvals` (
	`fleet` text NOT NULL,
	`counter` integer NOT NULL,
	`member_idx` integer NOT NULL,
	`set_version` integer NOT NULL,
	`address` text NOT NULL,
	`mldsa_sig` blob NOT NULL,
	`classical_json` text,
	`state` text NOT NULL,
	`tx` text,
	`error` text,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`fleet`, `counter`, `member_idx`, `set_version`)
);
--> statement-breakpoint
CREATE TABLE `artifacts` (
	`sha256` text PRIMARY KEY NOT NULL,
	`size` integer NOT NULL,
	`kind` text NOT NULL,
	`project` text,
	`version` text,
	`idf_ver` text,
	`chip_id` integer,
	`uploaded_by` text,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `beacons` (
	`fleet` text NOT NULL,
	`beacon_seq` integer NOT NULL,
	`data` text NOT NULL,
	`sig` blob NOT NULL,
	`revoked_list` text NOT NULL,
	`registry_block` integer NOT NULL,
	`issued` integer NOT NULL,
	PRIMARY KEY(`fleet`, `beacon_seq`)
);
--> statement-breakpoint
CREATE TABLE `chain_cursor` (
	`name` text PRIMARY KEY NOT NULL,
	`block` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `checkins` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`fleet` text NOT NULL,
	`device` text NOT NULL,
	`at` integer NOT NULL,
	`reported_counter` integer NOT NULL,
	`set_version` integer NOT NULL,
	`beacon_seq` integer NOT NULL,
	`offered_counter` integer,
	`user_agent` text
);
--> statement-breakpoint
CREATE INDEX `checkins_device` ON `checkins` (`fleet`,`device`);--> statement-breakpoint
CREATE TABLE `devices` (
	`fleet` text NOT NULL,
	`address` text NOT NULL,
	`device_key_sha256` text,
	`kem_key_sha256` text,
	`pubkey` blob,
	`card_json` text,
	`enroll_seq` integer DEFAULT 0 NOT NULL,
	`status` text DEFAULT 'seen' NOT NULL,
	`last_counter` integer DEFAULT 0 NOT NULL,
	`last_result` text,
	`last_checkin` integer,
	`running_version` text,
	PRIMARY KEY(`fleet`, `address`)
);
--> statement-breakpoint
CREATE TABLE `epoch_envelopes` (
	`fleet` text NOT NULL,
	`epoch` integer NOT NULL,
	`device` text NOT NULL,
	`envelope` blob NOT NULL,
	PRIMARY KEY(`fleet`, `epoch`, `device`)
);
--> statement-breakpoint
CREATE TABLE `epochs` (
	`fleet` text NOT NULL,
	`epoch` integer NOT NULL,
	`secret_enc` blob NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`fleet`, `epoch`)
);
--> statement-breakpoint
CREATE TABLE `events` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`fleet` text,
	`kind` text NOT NULL,
	`payload` text NOT NULL,
	`tx` text,
	`log_index` integer,
	`block` integer,
	`at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `events_tx_log` ON `events` (`tx`,`log_index`);--> statement-breakpoint
CREATE INDEX `events_fleet` ON `events` (`fleet`,`id`);--> statement-breakpoint
CREATE TABLE `fleets` (
	`fleet` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`set_version` integer NOT NULL,
	`threshold` integer NOT NULL,
	`paused` integer DEFAULT 0 NOT NULL,
	`pause_seq` integer DEFAULT 0 NOT NULL,
	`epoch` integer DEFAULT 1 NOT NULL,
	`latest_ready_counter` integer DEFAULT 0 NOT NULL,
	`created_tx` text,
	`created_at` integer NOT NULL,
	`state` text DEFAULT 'onchain' NOT NULL,
	`created_by` text
);
--> statement-breakpoint
CREATE TABLE `key_health` (
	`address` text PRIMARY KEY NOT NULL,
	`pinned_sha256` text,
	`chain_sha256` text,
	`registered` integer NOT NULL,
	`proven` integer NOT NULL,
	`drift` integer NOT NULL,
	`checked_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `nonces` (
	`nonce` text PRIMARY KEY NOT NULL,
	`created_at` integer NOT NULL,
	`used` integer DEFAULT 0 NOT NULL
);
--> statement-breakpoint
CREATE TABLE `pauses` (
	`fleet` text NOT NULL,
	`pause_seq` integer NOT NULL,
	`state` text NOT NULL,
	`signers` text NOT NULL,
	`tx` text,
	PRIMARY KEY(`fleet`, `pause_seq`)
);
--> statement-breakpoint
CREATE TABLE `receipts` (
	`fleet` text NOT NULL,
	`device` text NOT NULL,
	`boot_seq` integer NOT NULL,
	`data` text NOT NULL,
	`mldsa_sig` blob NOT NULL,
	`result` text NOT NULL,
	`code` text NOT NULL,
	`counter` integer NOT NULL,
	`state` text NOT NULL,
	`tx` text,
	`error` text,
	PRIMARY KEY(`fleet`, `device`, `boot_seq`)
);
--> statement-breakpoint
CREATE TABLE `relay_jobs` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`kind` text NOT NULL,
	`fleet` text,
	`idem` text NOT NULL,
	`calldata` blob NOT NULL,
	`state` text NOT NULL,
	`tx` text,
	`raw_tx` text,
	`nonce` integer,
	`error` text,
	`error_code` text,
	`meta` text,
	`attempts` integer DEFAULT 0 NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `relay_jobs_idem_unique` ON `relay_jobs` (`idem`);--> statement-breakpoint
CREATE INDEX `relay_jobs_state` ON `relay_jobs` (`state`);--> statement-breakpoint
CREATE TABLE `releases` (
	`fleet` text NOT NULL,
	`counter` integer NOT NULL,
	`set_version` integer NOT NULL,
	`project` text NOT NULL,
	`version` text NOT NULL,
	`image_sha256` text NOT NULL,
	`image_size` integer NOT NULL,
	`payload` text NOT NULL,
	`payload_sha256` text NOT NULL,
	`epoch` integer NOT NULL,
	`status` text NOT NULL,
	`data` text NOT NULL,
	`proposed_tx` text,
	`ready_tx` text,
	`revoked_tx` text,
	`revoke_reason` text,
	PRIMARY KEY(`fleet`, `counter`)
);
--> statement-breakpoint
CREATE TABLE `sessions` (
	`id` text PRIMARY KEY NOT NULL,
	`address` text NOT NULL,
	`created_at` integer NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE TABLE `set_members` (
	`fleet` text NOT NULL,
	`version` integer NOT NULL,
	`idx` integer NOT NULL,
	`address` text NOT NULL,
	`key_sha256` text NOT NULL,
	`pubkey` blob NOT NULL,
	PRIMARY KEY(`fleet`, `version`, `idx`)
);
--> statement-breakpoint
CREATE TABLE `set_signatures` (
	`fleet` text NOT NULL,
	`version` integer NOT NULL,
	`signer` text NOT NULL,
	`role` text NOT NULL,
	`mldsa_sig` blob NOT NULL,
	`classical_json` text,
	`verified_at` integer NOT NULL,
	PRIMARY KEY(`fleet`, `version`, `signer`, `role`)
);
--> statement-breakpoint
CREATE TABLE `sets` (
	`fleet` text NOT NULL,
	`version` integer NOT NULL,
	`threshold` integer NOT NULL,
	`data` text NOT NULL,
	`data_sha256` text NOT NULL,
	`beacon_key_sha256` text NOT NULL,
	`beacon_pubkey` blob,
	`tx` text,
	`onchain` integer DEFAULT 0 NOT NULL,
	PRIMARY KEY(`fleet`, `version`)
);
--> statement-breakpoint
CREATE TABLE `windows` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`opened_tx` text,
	`opened_height` integer,
	`expiry_height` integer,
	`max_txs` integer,
	`max_value` text,
	`allowed_targets` text,
	`closed` integer DEFAULT 0 NOT NULL
);
