import { useSearchParams } from "react-router-dom";
import {
  VERSION_FILTER_DIFFERS,
  VERSION_FILTER_PARAM,
} from "@/lib/agentVersionSkew";

/** The "version differs" filter, kept in the URL so a summary can link to it. */
export function useVersionDiffersFilter(): [boolean, (on: boolean) => void] {
  const [searchParams, setSearchParams] = useSearchParams();
  const on = searchParams.get(VERSION_FILTER_PARAM) === VERSION_FILTER_DIFFERS;
  function set(next: boolean) {
    setSearchParams(
      (prev: URLSearchParams) => {
        const params = new URLSearchParams(prev);
        if (next) params.set(VERSION_FILTER_PARAM, VERSION_FILTER_DIFFERS);
        else params.delete(VERSION_FILTER_PARAM);
        return params;
      },
      { replace: true },
    );
  }
  return [on, set];
}
