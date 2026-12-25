CREATE TABLE "slack_destination_accounts" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"destination_id" uuid NOT NULL,
	"connected_account_id" uuid NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "slack_destination_accounts_destination_account_uq" UNIQUE("destination_id","connected_account_id")
);
--> statement-breakpoint
CREATE TABLE "slack_destinations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"tenant_id" uuid NOT NULL,
	"name" text NOT NULL,
	"webhook_cipher" "bytea" NOT NULL,
	"coverage" text NOT NULL,
	"revision" integer NOT NULL,
	"last_posted_at" timestamp with time zone,
	"tested_at" timestamp with time zone,
	"failing_since" timestamp with time zone,
	"last_error" text,
	"retry_at" timestamp with time zone,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "slack_destinations_coverage_check" CHECK ("slack_destinations"."coverage" in ('every', 'selected'))
);
--> statement-breakpoint
ALTER TABLE "slack_destination_accounts" ADD CONSTRAINT "slack_destination_accounts_destination_id_slack_destinations_id_fk" FOREIGN KEY ("destination_id") REFERENCES "public"."slack_destinations"("id") ON DELETE CASCADE ON UPDATE NO ACTION NOT VALID;
--> statement-breakpoint
ALTER TABLE "slack_destination_accounts" ADD CONSTRAINT "slack_destination_accounts_connected_account_id_connected_accounts_id_fk" FOREIGN KEY ("connected_account_id") REFERENCES "public"."connected_accounts"("id") ON DELETE CASCADE ON UPDATE NO ACTION NOT VALID;
--> statement-breakpoint
ALTER TABLE "slack_destinations" ADD CONSTRAINT "slack_destinations_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE CASCADE ON UPDATE NO ACTION NOT VALID;
--> statement-breakpoint
CREATE INDEX ASYNC "slack_destination_accounts_account_idx" ON "slack_destination_accounts"("connected_account_id");
--> statement-breakpoint
CREATE INDEX ASYNC "slack_destinations_tenant_idx" ON "slack_destinations"("tenant_id");
