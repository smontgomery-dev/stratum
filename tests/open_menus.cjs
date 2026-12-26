// The menu's sections and submenus start closed. A test that clicks a page in the menu opens them first,
// as a person does. Use: openMenus(page), once per page.
module.exports = page => {
  const click = page.click.bind(page);
  page.click = async (selector,options) => {
    if (selector.includes('[data-page=')) await page.evaluate(selector => {
      const closed = [];
      for (let el = document.querySelector(selector)?.closest('#sidebar nav details'); el; el = el.parentElement.closest('details')) {
        if (!el.open) closed.unshift(el);
      }
      closed.forEach(el => el.querySelector('summary').click());
    },selector);
    return click(selector,options);
  };
};
