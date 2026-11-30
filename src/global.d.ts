export {};

declare module "*.vue" {
  import type { DefineComponent } from "vue";
  const component: DefineComponent<Record<string, unknown>, Record<string, unknown>, any>;
  export default component;
}

declare module "*.css";
declare module "*.scss";

declare global {
  interface Window {
    getTheme: () => string;
    getThemeFromStorage: () => string;
    maxSecretExpire: number;
    OTSCustomize: any;
    refreshTheme: () => void;
    setTheme: (theme: string) => void;
    useFormalLanguage: boolean;
    version: string;
  }
}
