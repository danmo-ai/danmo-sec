import { createApp } from "vue";
import { applyDqTheme } from "@danqing/dq-tokens";
import "@danqing/dq-tokens/dq-mac-light.css";
import "@danqing/dq-tokens/dq-recipe-light.css";
import "@danqing/dq-ui/style.css";
import App from "./App.vue";
import "./styles.css";

applyDqTheme("mac-light");
createApp(App).mount("#app");
