// Compile-time check that the hand-kept public types (../index.d.ts) match the implementation.
import type * as Public from "../index.js";
import type * as Impl from "./index.js";

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
const checks: [
  Same<Parameters<typeof Impl.init>[0], Public.ReDetectOptions>,
  Same<Awaited<ReturnType<typeof Impl.init>>, Awaited<ReturnType<typeof Public.init>>>,
  Same<NonNullable<Public.ReDetectOptions["onVerdict"]>, NonNullable<Impl.ReDetectOptions["onVerdict"]>>,
  Same<Public.ReDetectCollect, Impl.ReDetectCollect>,
] = [true, true, true, true];
export default checks;
