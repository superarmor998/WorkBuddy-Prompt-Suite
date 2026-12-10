import { analyzePE, keygen, scanTrialRegistry } from "./scanner-local.mjs";
import {
  COMMON_PORTS,
  DIRECTORY_PATHS,
  scanPorts,
  scanDirs,
  scanSQLi,
  scanXSS,
  scanLFI,
  scanCommandInjection,
  scanOpenRedirect,
  fingerprint,
  weakLogin,
  oneClick
} from "./scanner-web.mjs";
export {
  COMMON_PORTS,
  DIRECTORY_PATHS,
  analyzePE,
  fingerprint,
  keygen,
  oneClick,
  scanCommandInjection,
  scanDirs,
  scanLFI,
  scanOpenRedirect,
  scanPorts,
  scanSQLi,
  scanTrialRegistry,
  scanXSS,
  weakLogin
};
