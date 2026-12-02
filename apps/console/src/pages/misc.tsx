import { Component, type ReactNode } from "react";
import { Link } from "@tanstack/react-router";
import { LinkButton, Page, CopyButton } from "../ui";

export function NotFound() {
  return (
    <Page title="That page doesn't exist">
      <p className="text-muted max-w-prose">
        The link may be old, or the fleet may not exist on this service. Your fleet is safe — devices only
        install what your quorum signed.
      </p>
      <div className="mt-5 flex gap-3 flex-wrap">
        <LinkButton to="/">Go home</LinkButton>
        <LinkButton to="/fleets" variant="secondary">
          Fleets
        </LinkButton>
      </div>
    </Page>
  );
}

export function ErrorScreen({ error }: { error?: unknown }) {
  const msg = error instanceof Error ? error.message : "Unknown error";
  return (
    <Page title="Something went wrong">
      <p role="alert" className="text-bad">
        Something went wrong: {msg}. Code UI_ERROR.
      </p>
      <div className="mt-4 flex gap-3 items-center flex-wrap">
        <CopyButton text={`UI_ERROR ${msg}`} label="Copy code" />
        <Link to="/" className="underline">
          Go home
        </Link>
      </div>
    </Page>
  );
}

export class Boundary extends Component<{ children: ReactNode }, { error: unknown }> {
  override state = { error: null as unknown };
  static getDerivedStateFromError(error: unknown) {
    return { error };
  }
  override render() {
    return this.state.error ? <ErrorScreen error={this.state.error} /> : this.props.children;
  }
}
