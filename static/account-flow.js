(() => {
    document.querySelectorAll('[data-password-toggle]').forEach((button) => {
        button.addEventListener('click', () => {
            const inputId = button.getAttribute('data-password-toggle');
            const input = document.getElementById(inputId);
            if (!input) return;
            const shouldShow = input.type === 'password';
            input.type = shouldShow ? 'text' : 'password';
            button.textContent = shouldShow
                ? button.getAttribute('data-hide-label')
                : button.getAttribute('data-show-label');
            button.setAttribute('aria-label', shouldShow
                ? button.getAttribute('data-hide-label')
                : button.getAttribute('data-show-label'));
            button.setAttribute('aria-pressed', shouldShow ? 'true' : 'false');
        });
    });

    document.querySelectorAll('[data-registration-form]').forEach((form) => {
        const trial = form.querySelector('input[name="start_mode"][value="trial"]');
        const paid = form.querySelector('input[name="start_mode"][value="paid"]');
        const planGroup = form.querySelector('[data-paid-plan-group]');
        const trialSummary = form.querySelector('[data-trial-summary]');
        const paidSummary = form.querySelector('[data-paid-summary]');
        const finalStep = form.closest('.flow-panel')?.querySelector('[data-final-step]');
        if (!trial || !paid || !planGroup || !trialSummary || !paidSummary) return;

        const updateMode = () => {
            const isPaid = paid.checked;
            planGroup.hidden = !isPaid;
            trialSummary.hidden = isPaid;
            paidSummary.hidden = !isPaid;
            if (finalStep) {
                finalStep.textContent = isPaid
                    ? finalStep.getAttribute('data-paid-label')
                    : finalStep.getAttribute('data-trial-label');
            }
        };

        trial.addEventListener('change', updateMode);
        paid.addEventListener('change', updateMode);
        updateMode();
    });

    document.querySelectorAll('[data-checkout-form]').forEach((form) => {
        form.addEventListener('submit', (event) => {
            const submitter = event.submitter;
            const bypassInput = form.querySelector('input[name="bypass"]');
            if (bypassInput && submitter?.hasAttribute('data-bypass-checkout')) {
                bypassInput.value = 'true';
            }
            form.querySelectorAll('button[type="submit"]').forEach((button) => {
                button.disabled = true;
            });
            if (submitter?.getAttribute('data-loading-label')) {
                submitter.textContent = submitter.getAttribute('data-loading-label');
            }
        });
    });
})();
