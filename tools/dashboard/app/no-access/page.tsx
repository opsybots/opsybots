// SPDX-License-Identifier: Apache-2.0
export default function NoAccessPage() {
  return (
    <div className="mx-auto flex min-h-screen max-w-md flex-col justify-center space-y-3 p-8 text-center">
      <h1 className="text-lg font-semibold">No access</h1>
      <p className="text-sm text-fg-muted">
        Your account isn&apos;t a member of any workspace yet. Contact your administrator to be added.
      </p>
    </div>
  );
}
