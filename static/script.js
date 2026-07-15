document.addEventListener('DOMContentLoaded', () => {
    const chatHistory = document.getElementById('chatHistory');
    const userInput = document.getElementById('userInput');
    const sendBtn = document.getElementById('sendBtn');
    
    const orchestratorState = document.getElementById('orchestratorState');
    const stateTitle = document.getElementById('stateTitle');
    const stepReasoning = document.getElementById('stepReasoning');
    const stepConflict = document.getElementById('stepConflict');
    const stepExtraction = document.getElementById('stepExtraction');
    const payloadPreview = document.getElementById('payloadPreview');
    const jsonOutput = document.getElementById('jsonOutput');

    function appendUserMessage(text) {
        const msgHtml = `
            <div class="message user-message">
                <div class="avatar user-avatar"></div>
                <div class="message-content">
                    <p>${text}</p>
                </div>
            </div>
        `;
        chatHistory.insertAdjacentHTML('beforeend', msgHtml);
        scrollToBottom();
    }

    function appendSystemMessage(text, isError=false) {
        const colorStyle = isError ? 'color: var(--accent-error);' : '';
        const msgHtml = `
            <div class="message system-message">
                <div class="avatar system-avatar"></div>
                <div class="message-content" style="${colorStyle}">
                    <p>${text}</p>
                </div>
            </div>
        `;
        chatHistory.insertAdjacentHTML('beforeend', msgHtml);
        scrollToBottom();
    }

    function scrollToBottom() {
        chatHistory.scrollTop = chatHistory.scrollHeight;
    }

    // Delay helper to simulate orchestrator UI steps visually
    const delay = ms => new Promise(res => setTimeout(res, ms));

    async function handleSend() {
        const text = userInput.value.trim();
        if (!text) return;

        userInput.value = '';
        userInput.disabled = true;
        sendBtn.disabled = true;

        // 1. Show User Message
        appendUserMessage(text);
        
        // 2. Reset and Show Orchestrator UI
        orchestratorState.classList.add('active');
        stepReasoning.className = 'step';
        stepConflict.className = 'step';
        stepExtraction.className = 'step';
        payloadPreview.classList.remove('visible');
        
        // --- Step 1: Reasoning ---
        stateTitle.innerText = "Running Model 1 (o1) Reasoning...";
        stepReasoning.classList.add('active');
        
        try {
            // Send request to backend
            const response = await fetch('/api/book', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text: text })
            });
            const data = await response.json();
            
            // We got the response instantly, but we animate it for effect
            await delay(1200);
            stepReasoning.classList.replace('active', 'completed');
            
            // --- Step 2: Conflict Detection ---
            stateTitle.innerText = "Validating Constraints...";
            stepConflict.classList.add('active');
            await delay(1000);
            
            if (data.orchestration.trigger_external_webhook === false) {
                // Conflict detected
                stepConflict.classList.replace('active', 'error');
                stateTitle.innerText = "Conflict Detected - Execution Halted";
                await delay(800);
                
                // Final response
                appendSystemMessage(data.client_communication.body_html, false);
                
            } else {
                // No conflict
                stepConflict.classList.replace('active', 'completed');
                
                // --- Step 3: Extraction ---
                stateTitle.innerText = "Running Model 2 (Extraction)...";
                stepExtraction.classList.add('active');
                await delay(1000);
                
                jsonOutput.textContent = JSON.stringify(data.calendar_payload, null, 2);
                payloadPreview.classList.add('visible');
                stepExtraction.classList.replace('active', 'completed');
                stateTitle.innerText = "Payload Generated - Webhook Triggered";
                
                await delay(1500);
                
                // Final response
                appendSystemMessage(data.client_communication.body_html, false);
            }
            
        } catch (err) {
            console.error(err);
            appendSystemMessage("Fehler bei der Serverkommunikation.", true);
        }

        // Hide orchestrator UI after some time
        await delay(4000);
        orchestratorState.classList.remove('active');

        userInput.disabled = false;
        sendBtn.disabled = false;
        userInput.focus();
    }

    sendBtn.addEventListener('click', handleSend);
    userInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') handleSend();
    });
});
