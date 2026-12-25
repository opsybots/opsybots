// SPDX-License-Identifier: Apache-2.0
import { EnrollForm } from "./enroll-form";

export const dynamic = "force-dynamic";

export default function MfaPage() {
  return (
    <div className="space-y-6">
      <header className="space-y-1 border-b border-line pb-5">
        <h2 className="text-base font-semibold text-fg">Two-factor authentication</h2>
        <p className="max-w-prose text-sm text-fg-muted">
          Add a one-time code from an authenticator app to your sign-in.
        </p>
      </header>
      <div className="max-w-sm">
        <EnrollForm />
      </div>
    </div>
  );
}
