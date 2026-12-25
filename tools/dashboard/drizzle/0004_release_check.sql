CREATE TABLE "release_check" (
	"id" text PRIMARY KEY NOT NULL,
	"index_json" jsonb,
	"index_checked_at" timestamp with time zone,
	"checkin_at" timestamp with time zone,
	"last_error" text,
	"accounts_json" jsonb,
	"accounts_read_by" text,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "release_check_id_check" CHECK ("release_check"."id" = 'install')
);
--> statement-breakpoint
ALTER TABLE "installed_licenses" DROP CONSTRAINT "installed_licenses_source_check";
--> statement-breakpoint
ALTER TABLE "installed_licenses" ADD CONSTRAINT "installed_licenses_source_check" CHECK ("installed_licenses"."source" IN ('settings', 'stack', 'checkin')) NOT VALID;
