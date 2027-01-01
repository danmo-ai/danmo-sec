import { mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it } from "vitest";
import App from "./App.vue";

describe("App", () => {
  beforeEach(() => sessionStorage.clear());
  it("starts with a real authentication boundary", () => {
    const wrapper = mount(App);
    expect(wrapper.text()).toContain("连接安全控制面");
    expect(wrapper.text()).toContain("OIDC Access Token");
    expect(wrapper.find("input[type=url]").exists()).toBe(true);
  });
});
