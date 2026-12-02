import { createRootRoute, createRoute, createRouter, Outlet } from "@tanstack/react-router";
import { lazy, Suspense } from "react";
import { Layout } from "./shell";
import { Landing } from "./pages/landing";
import { FleetsPage, NewFleetPage } from "./pages/fleets";
import { ActivityPage, ChangeMembersPage, FleetOverview, MaintainersPage } from "./pages/fleet";
import { ApprovePage, NewReleasePage, ReleaseDetail, ReleasesPage } from "./pages/releases";
import { DeviceDetail, DevicesPage, EnrolDevicePage } from "./pages/devices";
import { ErrorScreen, NotFound } from "./pages/misc";
import { Skeleton } from "./ui";

// The virtual device, verifier and evidence pages load their heavier code on demand.
const TryPage = lazy(() => import("./pages/try").then((m) => ({ default: m.TryPage })));
const VerifyPage = lazy(() => import("./pages/verify").then((m) => ({ default: m.VerifyPage })));
const EvidencePage = lazy(() => import("./pages/evidence").then((m) => ({ default: m.EvidencePage })));
const wrap = (el: React.ReactNode) => (
  <Suspense
    fallback={
      <div className="mx-auto max-w-6xl px-4 py-8">
        <Skeleton label="Loading…" />
      </div>
    }
  >
    {el}
  </Suspense>
);

const root = createRootRoute({
  component: Layout,
  notFoundComponent: NotFound,
  errorComponent: ({ error }) => <ErrorScreen error={error} />,
});
const r = (path: string, component: () => React.ReactNode) =>
  createRoute({ getParentRoute: () => root, path, component });
const fleetRoot = createRoute({ getParentRoute: () => root, path: "/f/$fleet", component: Outlet });
const fr = (path: string, component: () => React.ReactNode) =>
  createRoute({ getParentRoute: () => fleetRoot, path, component });

const tree = root.addChildren([
  r("/", Landing),
  r("/try", () => wrap(<TryPage />)),
  r("/fleets", FleetsPage),
  r("/fleets/new", NewFleetPage),
  r("/verify", () => wrap(<VerifyPage />)),
  r("/evidence", () => wrap(<EvidencePage />)),
  r("/approve/$fleet/$counter", ApprovePage),
  fleetRoot.addChildren([
    fr("/", FleetOverview),
    fr("/releases", ReleasesPage),
    fr("/releases/new", NewReleasePage),
    fr("/releases/$counter", ReleaseDetail),
    fr("/devices", DevicesPage),
    fr("/devices/new", EnrolDevicePage),
    fr("/devices/$device", DeviceDetail),
    fr("/maintainers", MaintainersPage),
    fr("/maintainers/change", ChangeMembersPage),
    fr("/activity", ActivityPage),
  ]),
]);

export const router = createRouter({ routeTree: tree, defaultPreload: "intent" });
